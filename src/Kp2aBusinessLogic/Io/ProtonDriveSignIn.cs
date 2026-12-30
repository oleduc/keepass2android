// This file is part of Keepass2Android, Copyright 2026 Philipp Crocoll.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.

using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Android.Content;
using Newtonsoft.Json.Linq;
using Proton.Drive.Sdk.Account;
using Proton.Drive.Sdk.Account.Authentication;
using Proton.Sdk.Api;
using Proton.Sdk.Caching;

namespace keepass2android.Io
{
  /// <summary>
  /// Asks the user for the input which is required during sign-in. All methods return null if the user cancels.
  /// </summary>
  public interface IProtonDriveSignInUi
  {
    /// <summary>
    /// Shows Proton's CAPTCHA page and returns the token which it reports after it was solved
    /// </summary>
    Task<string?> SolveCaptchaAsync(string captchaUrl);
    Task<string?> GetSecondFactorCodeAsync(bool previousCodeWasWrong);
    /// <summary>
    /// Only required for accounts in two-password mode
    /// </summary>
    Task<string?> GetMailboxPasswordAsync(bool previousPasswordWasWrong);
  }

  /// <summary>
  /// Keeps the data which the SDK caches in memory. Only the key passphrases are meant to be stored.
  /// </summary>
  internal sealed class ProtonDriveSessionCache : ICacheRepository
  {
    //see SessionSecretCache in the SDK
    private const string PassphrasePrefix = "account:passphrase:";

    private readonly ConcurrentDictionary<string, byte[]> _entries = new();

    public ProtonDriveSessionCache()
    {
    }

    public ProtonDriveSessionCache(IReadOnlyDictionary<string, byte[]> keyPassphrases)
    {
      foreach (var (key, value) in keyPassphrases)
        _entries[key] = value;
    }

    public Dictionary<string, byte[]> GetKeyPassphrases()
    {
      return _entries.Where(e => e.Key.StartsWith(PassphrasePrefix, StringComparison.Ordinal)).ToDictionary(e => e.Key, e => e.Value);
    }

    public ValueTask EnsureValueFormatVersionAsync(string valueFormatVersion, CancellationToken cancellationToken)
    {
      return ValueTask.CompletedTask;
    }

    public ValueTask SetAsync(string key, ReadOnlyMemory<byte> value, CancellationToken cancellationToken)
    {
      _entries[key] = value.ToArray();
      return ValueTask.CompletedTask;
    }

    public ValueTask RemoveAsync(string key, CancellationToken cancellationToken)
    {
      _entries.TryRemove(key, out _);
      return ValueTask.CompletedTask;
    }

    public ValueTask ClearAsync()
    {
      _entries.Clear();
      return ValueTask.CompletedTask;
    }

    public ValueTask<byte[]?> TryGetAsync(string key, CancellationToken cancellationToken)
    {
      return ValueTask.FromResult(_entries.GetValueOrDefault(key));
    }

    public ValueTask DisposeAsync()
    {
      return ValueTask.CompletedTask;
    }
  }

  /// <summary>
  /// The SDK reports that a CAPTCHA is required, but not which one, and it can't send the solution.
  /// </summary>
  internal sealed class ProtonDriveHumanVerification
  {
    public const int HumanVerificationRequiredCode = 9001;
    public const int CaptchaValidationFailedCode = 12087;

    private const string TokenHeader = "x-pm-human-verification-token";
    private const string TokenTypeHeader = "x-pm-human-verification-token-type";
    private const string CaptchaType = "captcha";

    /// <summary>
    /// Token which identifies the challenge, null if none was requested or CAPTCHA is not among the offered methods.
    /// </summary>
    public string? ChallengeToken { get; private set; }

    /// <summary>
    /// Only sent once and only with the kind of request for which it was requested, because it can't be used again.
    /// </summary>
    public string? Solution { get; set; }

    private string? _challengedPath;

    public DelegatingHandler CreateHandler() => new Handler(this);

    private void ReadChallenge(string body, string? path)
    {
      try
      {
        JObject response = JObject.Parse(body);
        int? code = response.Value<int?>("Code");
        if (code != HumanVerificationRequiredCode)
        {
          Kp2aLog.Log("Proton rejected " + path + " with code " + code);
          return;
        }
        _challengedPath = path;
        ChallengeToken = null;
        if (response["Details"] is not JObject details)
          return;
        bool isCaptcha = details["HumanVerificationMethods"] is not JArray methods
                         || methods.Any(m => m.Value<string>() == CaptchaType);
        if (isCaptcha)
          ChallengeToken = details.Value<string>("HumanVerificationToken");
      }
      catch (Newtonsoft.Json.JsonException)
      {
        //not an API response
      }
    }

    private sealed class Handler(ProtonDriveHumanVerification owner) : DelegatingHandler
    {
      protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
      {
        string? path = request.RequestUri?.AbsolutePath;
        if (owner.Solution is { } solution && path == owner._challengedPath)
        {
          owner.Solution = null;
          request.Headers.Remove(TokenHeader);
          request.Headers.Remove(TokenTypeHeader);
          request.Headers.TryAddWithoutValidation(TokenHeader, solution);
          request.Headers.TryAddWithoutValidation(TokenTypeHeader, CaptchaType);
        }

        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.UnprocessableEntity)
        {
          //buffer the content because the SDK has to read it as well
          await response.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
          owner.ReadChallenge(await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false), path);
        }
        return response;
      }
    }
  }

  /// <summary>
  /// Signs in to a Proton account and stores the session
  /// </summary>
  public class ProtonDriveSignIn
  {
    private const string CaptchaUrl = "https://drive-api.proton.me/core/v4/captcha?Token=";
    private const int MaxCaptchaAttempts = 6;
    private const int UnprocessableEntity = 422;

    private readonly Context _context;
    private readonly ProtonDriveAccountStore _store;

    public ProtonDriveSignIn(Context context)
    {
      _context = context;
      _store = new ProtonDriveAccountStore(context);
    }

    /// <summary>
    /// Returns false if the user cancelled.
    /// </summary>
    public async Task<bool> SignInAsync(string username, string password, IProtonDriveSignInUi ui, CancellationToken cancellationToken = default)
    {
      var cache = new ProtonDriveSessionCache();
      byte[] passwordBytes = Encoding.UTF8.GetBytes(password);

      ProtonApiSession? session = await BeginSessionAsync(username, passwordBytes, cache, ui, cancellationToken).ConfigureAwait(false);
      if (session == null)
        return false;

      bool success = false;
      try
      {
        success = await CompleteSignInAsync(session, passwordBytes, cache, ui, cancellationToken).ConfigureAwait(false);
        if (success)
        {
          var (accessToken, refreshToken) = await session.TokenCredential.GetTokensAsync(cancellationToken).ConfigureAwait(false);
          _store.Save(new ProtonDriveAccount
          {
            Username = username,
            SessionId = session.SessionId.ToString(),
            UserId = session.UserId.ToString(),
            AccessToken = accessToken,
            RefreshToken = refreshToken,
            Scopes = session.Scopes.ToArray(),
            PasswordMode = (int)session.PasswordMode,
            KeyPassphrases = cache.GetKeyPassphrases()
          });
        }
        return success;
      }
      finally
      {
        if (!success)
          await TryEndSessionAsync(session).ConfigureAwait(false);
      }
    }

    private async Task<ProtonApiSession?> BeginSessionAsync(string username, byte[] password, ProtonDriveSessionCache cache,
      IProtonDriveSignInUi ui, CancellationToken cancellationToken)
    {
      var humanVerification = new ProtonDriveHumanVerification();
      var options = new ProtonSessionOptions
      {
        CacheRepository = cache,
        CustomHttpMessageHandlerFactory = humanVerification.CreateHandler
      };

      for (int attempt = 0; ; attempt++)
      {
        try
        {
          return await ProtonApiSession.BeginAsync(username, password, ProtonDriveClientInfo.GetAppVersion(_context), options, cancellationToken)
            .ConfigureAwait(false);
        }
        catch (ProtonApiException e) when (e.Code == ProtonDriveHumanVerification.HumanVerificationRequiredCode
                                           && humanVerification.ChallengeToken != null
                                           && attempt < MaxCaptchaAttempts)
        {
          string? solution = await ui.SolveCaptchaAsync(CaptchaUrl + Uri.EscapeDataString(humanVerification.ChallengeToken))
            .ConfigureAwait(false);
          if (solution == null)
            return null;
          humanVerification.Solution = solution;
        }
        catch (ProtonApiException e) when (e.Code == ProtonDriveHumanVerification.CaptchaValidationFailedCode
                                           && attempt < MaxCaptchaAttempts)
        {
          //wrong or expired solution: Proton sends a new challenge if we try again without one
          humanVerification.Solution = null;
        }
      }
    }

    private async Task<bool> CompleteSignInAsync(ProtonApiSession session, byte[] password, ProtonDriveSessionCache cache,
      IProtonDriveSignInUi ui, CancellationToken cancellationToken)
    {
      bool previousCodeWasWrong = false;
      while (session.IsWaitingForSecondFactorCode)
      {
        string? code = await ui.GetSecondFactorCodeAsync(previousCodeWasWrong).ConfigureAwait(false);
        if (code == null)
          return false;
        try
        {
          await session.ApplySecondFactorCodeAsync(code.Replace(" ", ""), cancellationToken).ConfigureAwait(false);
        }
        catch (ProtonApiException e) when (e.TransportCode == UnprocessableEntity)
        {
          previousCodeWasWrong = true;
        }
      }

      if (session.PasswordMode == PasswordMode.Single)
      {
        await session.ApplyDataPasswordAsync(password, cancellationToken).ConfigureAwait(false);
        await VerifyKeysAsync(session, cancellationToken).ConfigureAwait(false);
        return true;
      }

      bool previousPasswordWasWrong = false;
      while (true)
      {
        string? mailboxPassword = await ui.GetMailboxPasswordAsync(previousPasswordWasWrong).ConfigureAwait(false);
        if (mailboxPassword == null)
          return false;
        await session.ApplyDataPasswordAsync(Encoding.UTF8.GetBytes(mailboxPassword), cancellationToken).ConfigureAwait(false);
        try
        {
          await VerifyKeysAsync(session, cancellationToken).ConfigureAwait(false);
          return true;
        }
        //the SDK throws an exception without a code, or the one of the crypto library, if no key could be unlocked
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException || e is ProtonApiException { TransportCode: null, Code: 0 })
        {
          Kp2aLog.Log("Could not unlock Proton keys: " + e.Message);
          previousPasswordWasWrong = true;
        }
      }
    }

    /// <summary>
    /// Makes sure that we can decrypt the user's data
    /// </summary>
    private static async Task VerifyKeysAsync(ProtonApiSession session, CancellationToken cancellationToken)
    {
      var account = ProtonDriveClientInfo.CreateAccountClient(session);
      var address = await account.GetCurrentUserDefaultAddressAsync(cancellationToken).ConfigureAwait(false);
      await account.GetAddressPrimaryPrivateKeyAsync(address.Id, cancellationToken).ConfigureAwait(false);
    }

    internal static async Task TryEndSessionAsync(ProtonApiSession session)
    {
      try
      {
        await session.EndAsync().ConfigureAwait(false);
      }
      catch (Exception e)
      {
        Kp2aLog.Log("Failed to end Proton session: " + e.Message);
      }
    }
  }
}
