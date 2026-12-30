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


#if !NoNet
using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Google.Android.Material.Dialog;
using keepass2android.Io;

namespace keepass2android
{
  /// <summary>
  /// Dialogs for signing in to Proton Drive. The user enters the credentials in the browser.
  /// </summary>
  internal class ProtonDriveSignInDialog
  {
    private readonly Activity _activity;
    private readonly Action<string> _onSignedIn;
    private readonly Action _onCancel;

    /// <param name="onSignedIn">called with the path of the root folder of the account</param>
    public ProtonDriveSignInDialog(Activity activity, Action<string> onSignedIn, Action onCancel)
    {
      _activity = activity;
      _onSignedIn = onSignedIn;
      _onCancel = onCancel;
    }

    public void Show()
    {
      var store = new ProtonDriveAccountStore(_activity);
      string[] usernames = store.GetUsernames().Where(u => store.Load(u) != null).ToArray();
      if (usernames.Length == 0)
      {
        ShowSignIn();
        return;
      }

      string[] items = usernames.Append(_activity.GetString(Resource.String.protondrive_other_account)).ToArray();
      new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.protondrive_select_account)
        .SetItems(items, (sender, args) =>
        {
          if (args.Which < usernames.Length)
            Finish(usernames[args.Which]);
          else
            ShowSignIn();
        })
        .SetCancelable(false)
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => _onCancel())
        .Show();
    }

    private void Finish(string username)
    {
      _onSignedIn(ProtonDriveFileStorage.ProtocolId + "://" + username);
    }

    private void ShowSignIn()
    {
      new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.enter_protondrive_login_title)
        .SetMessage(Resource.String.protondrive_disclaimer)
        .SetCancelable(false)
        .SetPositiveButton(Resource.String.protondrive_open_browser, (sender, args) => SignIn())
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => _onCancel())
        .Show();
    }

    private bool IsActivityGone => _activity.IsFinishing || _activity.IsDestroyed;

    private async void SignIn()
    {
      using var cancellation = new CancellationTokenSource();
      Dialog waitDialog = new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.enter_protondrive_login_title)
        .SetMessage(Resource.String.protondrive_waiting_for_browser)
        .SetCancelable(false)
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => cancellation.Cancel())
        .Create();
      waitDialog.Show();

      string? username = null;
      Exception? error = null;
      try
      {
        var signIn = new ProtonDriveSignIn(_activity.ApplicationContext!);
        username = await Task.Run(() => signIn.SignInAsync(OpenBrowser, cancellation.Token));
      }
      catch (Exception e)
      {
        error = e;
      }

      //the session was stored if the sign-in succeeded, i.e. the user can select the account next time
      if (IsActivityGone)
        return;
      waitDialog.Dismiss();

      if (error == null)
      {
        //the browser is probably still in the foreground, so we may not start the next activity on our own
        new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.enter_protondrive_login_title)
          .SetMessage(_activity.GetString(Resource.String.protondrive_signed_in, username))
          .SetCancelable(false)
          .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => Finish(username!))
          .Show();
      }
      else if (cancellation.IsCancellationRequested)
        _onCancel();
      else
      {
        Kp2aLog.LogUnexpectedError(error);
        new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.protondrive_sign_in_failed)
          .SetMessage(Util.GetErrorMessage(error))
          .SetCancelable(false)
          .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => _onCancel())
          .Show();
      }
    }

    private void OpenBrowser(string url)
    {
      _activity.StartActivity(new Intent(Intent.ActionView, Android.Net.Uri.Parse(url)));
    }
  }
}
#endif
