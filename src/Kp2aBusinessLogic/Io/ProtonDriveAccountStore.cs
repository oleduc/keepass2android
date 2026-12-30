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

using System.Text;
using Android.Content;
using Android.Security.Keystore;
using Java.Security;
using Javax.Crypto;
using Javax.Crypto.Spec;
using Newtonsoft.Json;

namespace keepass2android.Io
{
  /// <summary>
  /// Everything required to resume a Proton session. The account password is never stored.
  /// </summary>
  public class ProtonDriveAccount
  {
    public string Username { get; set; } = "";
    public string SessionId { get; set; } = "";
    public string UserId { get; set; } = "";
    public string AccessToken { get; set; } = "";
    public string RefreshToken { get; set; } = "";
    public string[] Scopes { get; set; } = [];
    public int PasswordMode { get; set; }

    /// <summary>
    /// Passphrases of the account keys (derived from the password), by cache key
    /// </summary>
    public Dictionary<string, byte[]> KeyPassphrases { get; set; } = new();
  }

  /// <summary>
  /// Stores Proton sessions, encrypted with a key which can't leave the Android Keystore.
  /// </summary>
  public class ProtonDriveAccountStore
  {
    private const string PreferencesName = "KP2A-ProtonDrive-Accounts";
    private const string KeyAlias = "KP2A-ProtonDrive";
    private const string KeystoreName = "AndroidKeyStore";
    private const string Transformation = "AES/GCM/NoPadding";
    private const int IvLength = 12;
    private const int TagLengthBits = 128;

    private readonly Context _context;
    private readonly object _lock = new();

    public ProtonDriveAccountStore(Context context)
    {
      _context = context;
    }

    /// <summary>
    /// The Android Keystore supports AES keys since Android 6
    /// </summary>
    public static bool IsSupported => OperatingSystem.IsAndroidVersionAtLeast(23);

    private ISharedPreferences Preferences => _context.GetSharedPreferences(PreferencesName, FileCreationMode.Private)!;

    public IReadOnlyList<string> GetUsernames()
    {
      return Preferences.All?.Keys.OrderBy(k => k).ToList() ?? [];
    }

    public ProtonDriveAccount? Load(string username)
    {
      lock (_lock)
      {
        string? stored = Preferences.GetString(username, null);
        if (stored == null)
          return null;
        try
        {
          byte[] data = Convert.FromBase64String(stored);
          using var cipher = Cipher.GetInstance(Transformation)!;
          cipher.Init(CipherMode.DecryptMode, GetKey(), new GCMParameterSpec(TagLengthBits, data, 0, IvLength));
          byte[] plain = cipher.DoFinal(data, IvLength, data.Length - IvLength)!;
          return JsonConvert.DeserializeObject<ProtonDriveAccount>(Encoding.UTF8.GetString(plain));
        }
        catch (Exception e) when (e is GeneralSecurityException or FormatException or JsonException)
        {
          //e.g. preferences were restored from a backup, but the key was not. The user must sign in again.
          Kp2aLog.Log("Failed to read Proton Drive session: " + e);
          return null;
        }
      }
    }

    public void Save(ProtonDriveAccount account)
    {
      lock (_lock)
      {
        using var cipher = Cipher.GetInstance(Transformation)!;
        cipher.Init(CipherMode.EncryptMode, GetKey());
        byte[] encrypted = cipher.DoFinal(Encoding.UTF8.GetBytes(JsonConvert.SerializeObject(account)))!;
        byte[] data = [.. cipher.GetIV()!, .. encrypted];
        Preferences.Edit()!.PutString(account.Username, Convert.ToBase64String(data))!.Commit();
      }
    }

    public void Remove(string username)
    {
      lock (_lock)
      {
        Preferences.Edit()!.Remove(username)!.Commit();
      }
    }

    private static IKey GetKey()
    {
      if (!OperatingSystem.IsAndroidVersionAtLeast(23))
        throw new PlatformNotSupportedException();

      using KeyStore keyStore = KeyStore.GetInstance(KeystoreName)!;
      keyStore.Load(null);
      if (keyStore.GetKey(KeyAlias, null) is { } key)
        return key;

      using var generator = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, KeystoreName)!;
      generator.Init(new KeyGenParameterSpec.Builder(KeyAlias, KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt)
          .SetBlockModes(KeyProperties.BlockModeGcm)
          .SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone)
          .SetKeySize(256)
          .Build());
      return generator.GenerateKey()!;
    }
  }
}
