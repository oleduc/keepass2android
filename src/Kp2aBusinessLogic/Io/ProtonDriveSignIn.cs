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
using System.Security.Cryptography;
using System.Text;
using Android.Content;
using Newtonsoft.Json.Linq;
using Proton.Drive.Sdk.Account;
using Proton.Drive.Sdk.Account.Authentication;
using Proton.Drive.Sdk.Account.Users;
using Proton.Sdk.Api;
using Proton.Sdk.Caching;

namespace keepass2android.Io
{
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
  /// Signs in to a Proton account using the browser and stores the session. We never get to know the password.
  /// This works like authViaWeb() in the TypeScript code of the SDK, which is missing in the .NET code.
  /// </summary>
  public class ProtonDriveSignIn
  {
    private const string SignInUrl = "https://account.proton.me/desktop/login?app=drive&pv=3#payload=";
    /// <summary>
    /// Proton's client ID for third-party apps
    /// </summary>
    private const string AuthClientId = "external-drive";
    private const string ForksPath = "auth/v4/sessions/forks";
    private const int AccessLimitedCode = 2028;
    private const int NonceLength = 12;
    private const int TagLength = 16;

    private static readonly byte[] PayloadAssociatedData = Encoding.UTF8.GetBytes("fork");
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan SignInTimeout = TimeSpan.FromMinutes(10);

    private readonly Context _context;
    private readonly ProtonDriveAccountStore _store;

    public ProtonDriveSignIn(Context context)
    {
      _context = context;
      _store = new ProtonDriveAccountStore(context);
    }

    /// <summary>
    /// Returns the name of the account
    /// </summary>
    /// <param name="openBrowser">called with the URL of the sign-in page</param>
    public async Task<string> SignInAsync(Action<string> openBrowser, CancellationToken cancellationToken)
    {
      string appVersion = ProtonDriveClientInfo.GetAppVersion(_context);
      using HttpClient httpClient = new ProtonClientConfiguration(appVersion).CreateHttpClient(baseAddress: ProtonAccountDefaults.BaseUrl);

      JObject request = await GetAsync(httpClient, ForksPath, cancellationToken).ConfigureAwait(false)
        ?? throw new IOException("Proton did not accept the sign-in request");
      string selector = GetString(request, "Selector");

      byte[] encryptionKey = RandomNumberGenerator.GetBytes(32);
      string payload = $"0:{GetString(request, "UserCode")}:{Convert.ToBase64String(encryptionKey)}:{AuthClientId}";
      openBrowser(SignInUrl + Uri.EscapeDataString(payload));

      JObject response = await WaitForSignInAsync(httpClient, ForksPath + "/" + Uri.EscapeDataString(selector), cancellationToken)
        .ConfigureAwait(false);

      var cache = new ProtonDriveSessionCache();
      var session = ProtonApiSession.Resume(
        (ProtonSessionId)GetString(response, "UID"),
        "",
        default, //not known yet, and not used by the SDK
        GetString(response, "AccessToken"),
        GetString(response, "RefreshToken"),
        [],
        false,
        PasswordMode.Single,
        null,
        appVersion,
        new ProtonClientOptions { CacheRepository = cache });
      try
      {
        byte[] keyPassphrase = DecryptKeyPassphrase(encryptionKey, GetString(response, "Payload"));
        return await StoreSessionAsync(session, cache, keyPassphrase, cancellationToken).ConfigureAwait(false);
      }
      catch
      {
        await TryEndSessionAsync(session).ConfigureAwait(false);
        throw;
      }
    }

    private async Task<string> StoreSessionAsync(ProtonApiSession session, ProtonDriveSessionCache cache, byte[] keyPassphrase,
      CancellationToken cancellationToken)
    {
      var account = ProtonDriveClientInfo.CreateAccountClient(session);
      var user = (await account.Api.Users.GetAuthenticatedUserAsync(cancellationToken).ConfigureAwait(false)).User;
      foreach (var key in user.Keys.Where(k => k.IsActive))
        await session.SetAccountKeyPassphraseAsync(key.Id.ToString(), keyPassphrase, cancellationToken).ConfigureAwait(false);

      //make sure that we can decrypt the user's data
      var address = await account.GetCurrentUserDefaultAddressAsync(cancellationToken).ConfigureAwait(false);
      await account.GetAddressPrimaryPrivateKeyAsync(address.Id, cancellationToken).ConfigureAwait(false);

      string username = string.IsNullOrEmpty(user.EmailAddress) ? user.Name : user.EmailAddress;
      var (accessToken, refreshToken) = await session.TokenCredential.GetTokensAsync(cancellationToken).ConfigureAwait(false);
      _store.Save(new ProtonDriveAccount
      {
        Username = username,
        SessionId = session.SessionId.ToString(),
        UserId = user.Id.ToString(),
        AccessToken = accessToken,
        RefreshToken = refreshToken,
        KeyPassphrases = cache.GetKeyPassphrases()
      });
      return username;
    }

    private static async Task<JObject> WaitForSignInAsync(HttpClient httpClient, string path, CancellationToken cancellationToken)
    {
      var stopwatch = System.Diagnostics.Stopwatch.StartNew();
      while (stopwatch.Elapsed < SignInTimeout)
      {
        await Task.Delay(PollInterval, cancellationToken).ConfigureAwait(false);
        try
        {
          if (await GetAsync(httpClient, path, cancellationToken).ConfigureAwait(false) is { } response)
            return response;
        }
        catch (Exception e) when (e is not ProtonApiException && !cancellationToken.IsCancellationRequested)
        {
          //Android may block network access while the browser is in the foreground
          Kp2aLog.Log("Failed to check the state of the Proton sign-in: " + e.Message);
        }
      }
      throw new TimeoutException("The sign-in was not completed in time. Please try again.");
    }

    /// <summary>
    /// Returns null if the server can't process the request yet, i.e. the user did not sign in yet
    /// </summary>
    private static async Task<JObject?> GetAsync(HttpClient httpClient, string path, CancellationToken cancellationToken)
    {
      using HttpResponseMessage response = await httpClient.GetAsync(path, cancellationToken).ConfigureAwait(false);
      string body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
      JObject json;
      try
      {
        json = JObject.Parse(body);
      }
      catch (Newtonsoft.Json.JsonException e)
      {
        throw new IOException($"Unexpected response from Proton (HTTP {(int)response.StatusCode})", e);
      }
      if (response.IsSuccessStatusCode)
        return json;

      int code = json.Value<int?>("Code") ?? 0;
      string? error = json.Value<string>("Error");
      Kp2aLog.Log($"Proton sign-in: HTTP {(int)response.StatusCode}, code {code}: {error}");
      if (response.StatusCode == HttpStatusCode.UnprocessableEntity && code != AccessLimitedCode)
        return null;
      throw new ProtonApiException(error ?? $"HTTP {(int)response.StatusCode}", (int)response.StatusCode, code);
    }

    private static string GetString(JObject json, string name)
    {
      return json.Value<string>(name) ?? throw new IOException("Unexpected response from Proton: no " + name);
    }

    /// <summary>
    /// The browser encrypts the passphrase with the key from the URL, i.e. Proton's server can't read it
    /// </summary>
    private static byte[] DecryptKeyPassphrase(byte[] encryptionKey, string payload)
    {
      byte[] data = Convert.FromBase64String(payload);
      if (data.Length < NonceLength + TagLength)
        throw new IOException("Unexpected response from Proton: invalid payload");

      byte[] plain = new byte[data.Length - NonceLength - TagLength];
      using var aes = new AesGcm(encryptionKey, TagLength);
      aes.Decrypt(data.AsSpan(0, NonceLength), data.AsSpan(NonceLength, plain.Length), data.AsSpan(data.Length - TagLength), plain,
        PayloadAssociatedData);
      return Encoding.UTF8.GetBytes(GetString(JObject.Parse(Encoding.UTF8.GetString(plain)), "keyPassword"));
    }

    private static async Task TryEndSessionAsync(ProtonApiSession session)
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
