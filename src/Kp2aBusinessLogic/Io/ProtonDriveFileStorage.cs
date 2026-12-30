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


using System.Text.RegularExpressions;
using Android.Content;
using Android.OS;
using KeePassLib.Serialization;
using KeePassLib.Utility;
using Proton.Drive.Sdk;
using Proton.Drive.Sdk.Account;
using Proton.Drive.Sdk.Account.Authentication;
using Proton.Drive.Sdk.Nodes;
using Proton.Sdk.Caching;
using Proton.Sdk.Configuration;
using Proton.Sdk.Telemetry;

namespace keepass2android.Io
{
  internal static class ProtonDriveClientInfo
  {
    /// <summary>
    /// Proton requires third-party apps to identify as external-drive-{name}@{semver}-{channel}
    /// </summary>
    public static string GetAppVersion(Context context)
    {
      string versionName = context.PackageManager!.GetPackageInfo(context.PackageName!, 0)!.VersionName ?? "";
      Match match = Regex.Match(versionName, @"^(\d+)(?:\.(\d+))?(?:\.(\d+))?");
      string Part(int i) => match.Groups[i].Success ? int.Parse(match.Groups[i].Value).ToString() : "0";
      string channel = versionName.Contains('-') ? "beta" : "stable";
      return $"external-drive-keepass2android@{Part(1)}.{Part(2)}.{Part(3)}-{channel}";
    }

    public static ProtonApiSession ResumeSession(Context context, string sessionId, string username, string accessToken,
      string refreshToken, ProtonDriveSessionCache cache)
    {
      return ProtonApiSession.Resume(
        (ProtonSessionId)sessionId,
        username,
        //the SDK doesn't use the user id, the scopes and the password mode of a resumed session
        default,
        accessToken,
        refreshToken,
        [],
        false,
        PasswordMode.Single,
        null,
        GetAppVersion(context),
        new ProtonClientOptions { CacheRepository = cache });
    }

    public static ProtonAccountClient CreateAccountClient(ProtonApiSession session)
    {
      return new ProtonAccountClient(session.CreateHttpClientFactory(), new InMemoryCacheRepository(), session.SessionSecretCache,
        NullTelemetry.Instance);
    }
  }

  /// <summary>
  /// Accesses "My files" in Proton Drive. Paths have the form protondrive://username/folder/file.kdbx
  /// </summary>
  public class ProtonDriveFileStorage : IFileStorage
  {
    public const string ProtocolId = "protondrive";
    private const string Prefix = ProtocolId + "://";
    private const string ClientUidPreferenceKey = "KP2A-ProtonDrive-ClientUid";
    private const string MediaType = "application/octet-stream";

    /// <summary>
    /// An account with an active session
    /// </summary>
    private sealed class AccountClient(string sessionId, ProtonDriveClient drive)
    {
      public string SessionId { get; } = sessionId;
      public ProtonDriveClient Drive { get; } = drive;

      private readonly Dictionary<string, NodeUid> _uidByPath = new();

      public bool TryGetCachedUid(string path, out NodeUid uid)
      {
        lock (_uidByPath)
          return _uidByPath.TryGetValue(path, out uid);
      }

      public void CacheUid(string path, NodeUid uid)
      {
        lock (_uidByPath)
          _uidByPath[path] = uid;
      }

      public void RemoveCachedUid(string path)
      {
        lock (_uidByPath)
          _uidByPath.Remove(path);
      }
    }

    private readonly Context _context;
    private readonly ProtonDriveAccountStore _store;
    private readonly Dictionary<string, AccountClient> _clients = new();

    public ProtonDriveFileStorage(Context context)
    {
      _context = context;
      _store = new ProtonDriveAccountStore(context);
    }

    public IEnumerable<string> SupportedProtocols
    {
      get { yield return ProtocolId; }
    }

    public bool UserShouldBackup => false;

    #region paths

    /// <summary>
    /// Splits a path into the account and the names of the folders/file. The latter is empty for the root folder.
    /// </summary>
    private static (string Account, string[] Names) SplitPath(string path)
    {
      if (!path.StartsWith(Prefix, StringComparison.Ordinal))
        throw new ArgumentException("Invalid Proton Drive path: " + path);
      string[] parts = path.Substring(Prefix.Length).Split('/', StringSplitOptions.RemoveEmptyEntries);
      if (parts.Length == 0)
        throw new ArgumentException("Invalid Proton Drive path: " + path);
      return (parts[0], parts[1..]);
    }

    private static string CombinePath(string parent, string name)
    {
      return parent.TrimEnd('/') + "/" + name;
    }

    #endregion

    #region access to Proton Drive

    /// <summary>
    /// IFileStorage is synchronous. Make sure we don't block a synchronization context.
    /// </summary>
    private static T Run<T>(Func<Task<T>> action)
    {
      return Task.Run(action).GetAwaiter().GetResult();
    }

    private AccountClient GetClient(string username)
    {
      lock (_clients)
      {
        ProtonDriveAccount account = _store.Load(username)
          ?? throw new Exception($"Not signed in to Proton Drive as {username}. "
                                 + "Please select Proton Drive as storage type and sign in again.");

        //the session id changes if the user signed in again
        if (_clients.TryGetValue(username, out var existingClient) && existingClient.SessionId == account.SessionId)
          return existingClient;

        var client = new AccountClient(account.SessionId, CreateDriveClient(account));
        _clients[username] = client;
        return client;
      }
    }

    private ProtonDriveClient CreateDriveClient(ProtonDriveAccount account)
    {
      var session = ProtonDriveClientInfo.ResumeSession(_context, account.SessionId, account.Username, account.AccessToken,
        account.RefreshToken, new ProtonDriveSessionCache(account.KeyPassphrases));

      session.TokenCredential.TokensRefreshed += (accessToken, refreshToken) =>
      {
        UpdateStoredSession(account, () =>
        {
          account.AccessToken = accessToken;
          account.RefreshToken = refreshToken;
          _store.Save(account);
        });
      };
      session.Ended += () => UpdateStoredSession(account, () => _store.Remove(account.Username));

      return new ProtonDriveClient(session.CreateHttpClientFactory(), ProtonDriveClientInfo.CreateAccountClient(session),
        AlwaysDisabledFeatureFlagProvider.Instance, NullTelemetry.Instance, new ProtonDriveClientOptions { Uid = GetClientUid() });
    }

    /// <summary>
    /// Performs the action unless the session was replaced by a newer one in the meantime
    /// </summary>
    private void UpdateStoredSession(ProtonDriveAccount account, Action action)
    {
      try
      {
        if (_store.Load(account.Username)?.SessionId == account.SessionId)
          action();
      }
      catch (Exception e)
      {
        Kp2aLog.LogUnexpectedError(e);
      }
    }

    /// <summary>
    /// Identifies this installation. Proton uses this to let us replace uploads which we didn't complete.
    /// </summary>
    private string GetClientUid()
    {
      var preferences = Android.Preferences.PreferenceManager.GetDefaultSharedPreferences(_context)!;
      string? uid = preferences.GetString(ClientUidPreferenceKey, null);
      if (uid == null)
      {
        uid = Guid.NewGuid().ToString();
        preferences.Edit()!.PutString(ClientUidPreferenceKey, uid)!.Commit();
      }
      return uid;
    }

    private static string? GetName(Node node)
    {
      //the result is an error if the name could not be decrypted
      return node.Name.TryGetValueElseError(out string? name, out _) ? name : null;
    }

    private static async Task<List<Node>> GetChildrenAsync(AccountClient client, Node folder, CancellationToken cancellationToken)
    {
      var children = new List<Node>();
      var uids = client.Drive.EnumerateFolderChildrenNodeUidsAsync(folder.Uid, cancellationToken);
      await foreach (var child in client.Drive.EnumerateNodesAsync(uids, cancellationToken).ConfigureAwait(false))
      {
        if (child.TryGetValueElseError(out Node? node, out Exception? error))
        {
          if (node.TrashTime == null && GetName(node) != null)
            children.Add(node);
        }
        else
          Kp2aLog.Log("Skipping Proton Drive node: " + error);
      }
      return children;
    }

    /// <summary>
    /// Returns the current state of the node or null if it does not exist
    /// </summary>
    private static async Task<Node?> TryGetNodeAsync(AccountClient client, string[] names, CancellationToken cancellationToken)
    {
      Node node = await client.Drive.GetMyFilesFolderAsync(cancellationToken).ConfigureAwait(false);
      string path = "";
      foreach (string name in names)
      {
        path = CombinePath(path, name);
        Node? child = null;

        //don't enumerate the full folder if we already know the node, but check if it was moved, renamed or deleted
        if (client.TryGetCachedUid(path, out NodeUid uid))
        {
          child = await client.Drive.GetNodeAsync(uid, cancellationToken).ConfigureAwait(false);
          if (child == null || child.TrashTime != null || child.ParentUid != node.Uid || GetName(child) != name)
          {
            client.RemoveCachedUid(path);
            child = null;
          }
        }

        child ??= (await GetChildrenAsync(client, node, cancellationToken).ConfigureAwait(false))
          .FirstOrDefault(c => GetName(c) == name);
        if (child == null)
          return null;

        client.CacheUid(path, child.Uid);
        node = child;
      }
      return node;
    }

    private static async Task<Node> GetNodeAsync(AccountClient client, string[] names, CancellationToken cancellationToken)
    {
      return await TryGetNodeAsync(client, names, cancellationToken).ConfigureAwait(false)
        ?? throw new FileNotFoundException("File not found in Proton Drive: /" + string.Join("/", names));
    }

    private static async Task<FileNode> GetFileNodeAsync(AccountClient client, string[] names, CancellationToken cancellationToken)
    {
      return await GetNodeAsync(client, names, cancellationToken).ConfigureAwait(false) as FileNode
        ?? throw new IOException("Not a file: /" + string.Join("/", names));
    }

    #endregion

    #region reading

    public Stream OpenFileForRead(IOConnectionInfo ioc)
    {
      var (account, names) = SplitPath(ioc.Path);
      return Run<Stream>(async () =>
      {
        var client = GetClient(account);
        FileNode file = await GetFileNodeAsync(client, names, default).ConfigureAwait(false);

        var content = new MemoryStream();
        using var downloader = await client.Drive.GetFileDownloaderAsync(file.ActiveRevision.Uid, default).ConfigureAwait(false);
        await using (var download = downloader.DownloadToStream(content, (_, _) => { }, default))
        {
          //throws if the data could not be verified
          await download.Completion.ConfigureAwait(false);
        }
        content.Position = 0;
        return content;
      });
    }

    public IEnumerable<FileDescription> ListContents(IOConnectionInfo ioc)
    {
      var (account, names) = SplitPath(ioc.Path);
      return Run(async () =>
      {
        var client = GetClient(account);
        Node folder = await GetNodeAsync(client, names, default).ConfigureAwait(false);
        List<Node> children = await GetChildrenAsync(client, folder, default).ConfigureAwait(false);
        return children
          //can't be represented in our paths
          .Where(n => !GetName(n)!.Contains('/'))
          .Select(n => MakeFileDescription(n, GetName(n)!, CombinePath(ioc.Path, GetName(n)!)))
          .ToList();
      });
    }

    public FileDescription GetFileDescription(IOConnectionInfo ioc)
    {
      var (account, names) = SplitPath(ioc.Path);
      return Run(async () =>
      {
        Node node = await GetNodeAsync(GetClient(account), names, default).ConfigureAwait(false);
        return MakeFileDescription(node, names.LastOrDefault() ?? account, ioc.Path);
      });
    }

    private static FileDescription MakeFileDescription(Node node, string name, string path)
    {
      var revision = (node as FileNode)?.ActiveRevision;
      return new FileDescription
      {
        CanRead = true,
        CanWrite = true,
        DisplayName = name,
        IsDirectory = node is FolderNode,
        //the file chooser expects UTC
        LastModified = revision?.ClaimedModificationTime?.UtcDateTime ?? revision?.CreationTime ?? node.CreationTime,
        Path = path,
        SizeInBytes = revision == null ? 0 : revision.ClaimedSize ?? revision.StorageSize
      };
    }

    public string GetCurrentFileVersionFast(IOConnectionInfo ioc)
    {
      return null!;
    }

    public bool CheckForFileChangeFast(IOConnectionInfo ioc, string previousFileVersion)
    {
      return false;
    }

    #endregion

    #region writing

    private sealed class WriteTransaction(ProtonDriveFileStorage storage, string path) : IWriteTransaction
    {
      private readonly MemoryStream _content = new();

      public Stream OpenFile() => _content;

      public void CommitWrite()
      {
        //ToArray also works if the stream was closed by the caller
        storage.Upload(path, _content.ToArray());
      }

      public void Dispose() => _content.Dispose();
    }

    public IWriteTransaction OpenWriteTransaction(IOConnectionInfo ioc, bool useFileTransaction)
    {
      //uploads are always atomic: the new revision becomes active after it was uploaded completely
      return new WriteTransaction(this, ioc.Path);
    }

    private void Upload(string path, byte[] content)
    {
      var (account, names) = SplitPath(path);
      if (names.Length == 0)
        throw new ArgumentException("Can't write to a folder");

      Run(async () =>
      {
        var client = GetClient(account);
        var metadata = new FileUploadMetadata { LastModificationTime = DateTimeOffset.UtcNow };

        Node? existing = await TryGetNodeAsync(client, names, default).ConfigureAwait(false);
        using var uploader = existing switch
        {
          //the server rejects this if there is a newer revision in the meantime
          FileNode file => await client.Drive.GetFileRevisionUploaderAsync(file.ActiveRevision.Uid, content.Length, metadata, default)
            .ConfigureAwait(false),
          null => await client.Drive.GetFileUploaderAsync(
            (await GetNodeAsync(client, names[..^1], default).ConfigureAwait(false)).Uid,
            names[^1], MediaType, content.Length, metadata, false, default).ConfigureAwait(false),
          _ => throw new IOException("Not a file: " + path)
        };

        using var stream = new MemoryStream(content, false);
        await using var upload = uploader.UploadFromStream(stream, [], null,
          () => System.Security.Cryptography.SHA1.HashData(content), default);
        var result = await upload.Completion.ConfigureAwait(false);
        client.CacheUid(CombinePath("", string.Join("/", names)), result.NodeUid);
        return true;
      });
    }

    public void CreateDirectory(IOConnectionInfo ioc, string newDirName)
    {
      var (account, names) = SplitPath(ioc.Path);
      Run(async () =>
      {
        var client = GetClient(account);
        Node parent = await GetNodeAsync(client, names, default).ConfigureAwait(false);
        return await client.Drive.CreateFolderAsync(parent.Uid, newDirName, DateTimeOffset.UtcNow, default).ConfigureAwait(false);
      });
    }

    public void Delete(IOConnectionInfo ioc)
    {
      var (account, names) = SplitPath(ioc.Path);
      if (names.Length == 0)
        throw new ArgumentException("Can't delete the root folder");
      Run(async () =>
      {
        var client = GetClient(account);
        Node node = await GetNodeAsync(client, names, default).ConfigureAwait(false);
        //moves to the trash, i.e. the user can still restore the file
        await foreach (var result in client.Drive.TrashNodesAsync([node.Uid], default).ConfigureAwait(false))
        {
          if (result.TryGetError(out Exception? error))
            throw new IOException("Failed to delete file: " + error.Message, error);
        }
        return true;
      });
    }

    #endregion

    #region setup and path handling

    public void StartSelectFile(IFileStorageSetupInitiatorActivity activity, bool isForSave, int requestCode, string protocolId)
    {
      activity.PerformManualFileSelect(isForSave, requestCode, protocolId);
    }

    public void PrepareFileUsage(Context ctx, IOConnectionInfo ioc)
    {
    }

    public void PrepareFileUsage(IFileStorageSetupInitiatorActivity activity, IOConnectionInfo ioc, int requestCode,
      bool alwaysReturnSuccess)
    {
      Intent intent = new Intent();
      activity.IocToIntent(intent, ioc);
      activity.OnImmediateResult(requestCode, (int)FileStorageResults.FileUsagePrepared, intent);
    }

    public bool RequiresSetup(IOConnectionInfo ioConnection) => false;

    public bool RequiresCredentials(IOConnectionInfo ioc) => false;

    public void OnCreate(IFileStorageSetupActivity activity, Bundle savedInstanceState)
    {
    }

    public void OnResume(IFileStorageSetupActivity activity)
    {
    }

    public void OnStart(IFileStorageSetupActivity activity)
    {
    }

    public void OnActivityResult(IFileStorageSetupActivity activity, int requestCode, int resultCode, Intent data)
    {
    }

    public string GetFilenameWithoutPathAndExt(IOConnectionInfo ioc)
    {
      return UrlUtil.StripExtension(UrlUtil.GetFileName(ioc.Path));
    }

    public string GetFileExtension(IOConnectionInfo ioc)
    {
      return UrlUtil.GetExtension(ioc.Path);
    }

    public string GetDisplayName(IOConnectionInfo ioc)
    {
      return ioc.GetDisplayName();
    }

    public string CreateFilePath(string parent, string newFilename)
    {
      return CombinePath(parent, newFilename);
    }

    public IOConnectionInfo GetParentPath(IOConnectionInfo ioc)
    {
      return IoUtil.GetParentPath(ioc);
    }

    public IOConnectionInfo GetFilePath(IOConnectionInfo folderPath, string filename)
    {
      IOConnectionInfo res = folderPath.CloneDeep();
      res.Path = CreateFilePath(res.Path, filename);
      return res;
    }

    public bool IsPermanentLocation(IOConnectionInfo ioc) => true;

    public bool IsReadOnly(IOConnectionInfo ioc, OptionalOut<UiStringKey>? reason = null) => false;

    public string IocToPath(IOConnectionInfo ioc) => ioc.Path;

    #endregion
  }
}
