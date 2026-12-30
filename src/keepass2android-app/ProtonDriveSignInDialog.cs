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
using System.Threading.Tasks;
using Android.App;
using Android.Content;
using Android.Views;
using Android.Webkit;
using Android.Widget;
using Google.Android.Material.Dialog;
using Java.Interop;
using keepass2android.Io;

namespace keepass2android
{
  /// <summary>
  /// Dialogs for signing in to Proton Drive
  /// </summary>
  internal class ProtonDriveSignInDialog : IProtonDriveSignInUi
  {
    private readonly Activity _activity;
    private readonly Action<string> _onSignedIn;
    private readonly Action _onCancel;
    private Dialog _progressDialog;

    /// <param name="onSignedIn">called with the path of the root folder of the account</param>
    public ProtonDriveSignInDialog(Activity activity, Action<string> onSignedIn, Action onCancel)
    {
      _activity = activity;
      _onSignedIn = onSignedIn;
      _onCancel = onCancel;
    }

    /// <param name="username">null to let the user enter it</param>
    public void Show(string username)
    {
      var store = new ProtonDriveAccountStore(_activity);
      var knownUsernames = store.GetUsernames();

      View contents = _activity.LayoutInflater.Inflate(Resource.Layout.protondrivecredentials, null);
      var userView = contents.FindViewById<AutoCompleteTextView>(Resource.Id.protondrive_user);
      var passwordView = contents.FindViewById<EditText>(Resource.Id.protondrive_password);
      var signedInHint = contents.FindViewById<TextView>(Resource.Id.protondrive_signed_in_hint);

      void UpdateHint() => signedInHint.Visibility = knownUsernames.Contains(userView.Text?.Trim()) ? ViewStates.Visible : ViewStates.Gone;

      userView.Adapter = new ArrayAdapter(_activity, Android.Resource.Layout.SimpleListItem1, Android.Resource.Id.Text1, knownUsernames.ToArray());
      userView.TextChanged += (sender, args) => UpdateHint();
      userView.Text = username ?? knownUsernames.FirstOrDefault() ?? "";
      UpdateHint();

      var dialog = new MaterialAlertDialogBuilder(_activity)
        .SetTitle(Resource.String.enter_protondrive_login_title)
        .SetView(contents)
        .SetCancelable(false)
        .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => { })
        .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => _onCancel())
        .Create();
      dialog.Show();
      //don't use the handler of the builder because it always closes the dialog
      dialog.GetButton((int)DialogButtonType.Positive).Click += (sender, args) =>
      {
        string user = userView.Text?.Trim() ?? "";
        string password = passwordView.Text ?? "";
        if (user == "" || user.Contains('/'))
        {
          userView.RequestFocus();
          return;
        }
        if (password == "")
        {
          if (store.Load(user) == null)
          {
            passwordView.RequestFocus();
            return;
          }
          dialog.Dismiss();
          _onSignedIn(ProtonDriveFileStorage.ProtocolId + "://" + user);
          return;
        }
        dialog.Dismiss();
        SignIn(user, password);
      };
    }

    private async void SignIn(string user, string password)
    {
      try
      {
        ShowProgress();
        //leave the UI thread, the methods of IProtonDriveSignInUi switch back
        bool success = await Task.Run(() => new ProtonDriveSignIn(_activity.ApplicationContext).SignInAsync(user, password, this));
        HideProgress();
        if (success)
          _onSignedIn(ProtonDriveFileStorage.ProtocolId + "://" + user);
        else
          _onCancel();
      }
      catch (Exception e)
      {
        Kp2aLog.LogUnexpectedError(e);
        HideProgress();
        if (IsActivityGone)
          return;
        new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.protondrive_sign_in_failed)
          .SetMessage(Util.GetErrorMessage(e))
          .SetCancelable(false)
          .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => Show(user))
          .Show();
      }
    }

    private bool IsActivityGone => _activity.IsFinishing || _activity.IsDestroyed;

    private void ShowProgress()
    {
      if (IsActivityGone)
        return;
      _progressDialog = new MaterialAlertDialogBuilder(_activity)
        .SetMessage(Resource.String.progress_title)
        .SetCancelable(false)
        .Create();
      _progressDialog.Show();
    }

    private void HideProgress()
    {
      if (!IsActivityGone)
        _progressDialog?.Dismiss();
      _progressDialog = null;
    }

    /// <summary>
    /// Shows a dialog on the UI thread. The result is null if the dialog was cancelled.
    /// </summary>
    private Task<string> AskUser(Action<TaskCompletionSource<string>> showDialog)
    {
      var result = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
      _activity.RunOnUiThread(() =>
      {
        try
        {
          if (IsActivityGone)
          {
            result.TrySetResult(null);
            return;
          }
          HideProgress();
          showDialog(result);
        }
        catch (Exception e)
        {
          result.TrySetException(e);
        }
      });
      return result.Task;
    }

    private void SetResult(TaskCompletionSource<string> result, string value)
    {
      if (value != null)
        ShowProgress();
      result.TrySetResult(value);
    }

    private Task<string> AskForText(int titleId, int messageId, Android.Text.InputTypes inputType)
    {
      return AskUser(result =>
      {
        View contents = _activity.LayoutInflater.Inflate(Resource.Layout.protondriveinput, null);
        contents.FindViewById<TextView>(Resource.Id.protondrive_input_message).SetText(messageId);
        var input = contents.FindViewById<EditText>(Resource.Id.protondrive_input);
        input.InputType = inputType;

        new MaterialAlertDialogBuilder(_activity)
          .SetTitle(titleId)
          .SetView(contents)
          .SetCancelable(false)
          .SetPositiveButton(Android.Resource.String.Ok, (sender, args) => SetResult(result, input.Text ?? ""))
          .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => SetResult(result, null))
          .Show();
        input.RequestFocus();
      });
    }

    public Task<string> GetSecondFactorCodeAsync(bool previousCodeWasWrong)
    {
      return AskForText(Resource.String.protondrive_2fa_title,
        previousCodeWasWrong ? Resource.String.protondrive_2fa_wrong : Resource.String.protondrive_2fa_message,
        Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextFlagNoSuggestions);
    }

    public Task<string> GetMailboxPasswordAsync(bool previousPasswordWasWrong)
    {
      return AskForText(Resource.String.protondrive_mailbox_password_title,
        previousPasswordWasWrong ? Resource.String.protondrive_mailbox_password_wrong : Resource.String.protondrive_mailbox_password_message,
        Android.Text.InputTypes.ClassText | Android.Text.InputTypes.TextVariationPassword);
    }

    public Task<string> SolveCaptchaAsync(string captchaUrl)
    {
      return AskUser(result =>
      {
        var webView = new WebView(_activity);
        Dialog dialog = null;

        void Finish(string token)
        {
          if (result.Task.IsCompleted)
            return;
          SetResult(result, token);
          dialog?.Dismiss();
          webView.Destroy();
        }

        webView.Settings.JavaScriptEnabled = true;
        webView.Settings.DomStorageEnabled = true;
        webView.Settings.AllowFileAccess = false;
        webView.Settings.AllowContentAccess = false;
        webView.SetWebViewClient(new CaptchaWebViewClient());
        webView.AddJavascriptInterface(new CaptchaInterface(token => _activity.RunOnUiThread(() => Finish(token))), CaptchaInterface.Name);

        var container = new FrameLayout(_activity);
        int height = (int)(_activity.Resources.DisplayMetrics.HeightPixels * 0.6);
        container.AddView(webView, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MatchParent, height));

        dialog = new MaterialAlertDialogBuilder(_activity)
          .SetTitle(Resource.String.protondrive_captcha_title)
          .SetView(container)
          .SetCancelable(false)
          .SetNegativeButton(Android.Resource.String.Cancel, (sender, args) => Finish(null))
          .Create();
        dialog.Show();
        webView.LoadUrl(captchaUrl);
      });
    }

    /// <summary>
    /// Called by Proton's CAPTCHA page
    /// </summary>
    private class CaptchaInterface : Java.Lang.Object
    {
      public const string Name = "AndroidInterface";

      private readonly Action<string> _onSolved;

      public CaptchaInterface(Action<string> onSolved)
      {
        _onSolved = onSolved;
      }

      public CaptchaInterface(IntPtr handle, Android.Runtime.JniHandleOwnership transfer)
        : base(handle, transfer)
      {
      }

      [JavascriptInterface]
      [Export("receiveResponse")]
      public void ReceiveResponse(string token)
      {
        if (!string.IsNullOrEmpty(token))
          _onSolved?.Invoke(token);
      }

      [JavascriptInterface]
      [Export("receiveExpiredResponse")]
      public void ReceiveExpiredResponse(string token)
      {
        //the page lets the user try again
      }
    }

    private class CaptchaWebViewClient : WebViewClient
    {
#pragma warning disable CS0672, CS0618 // the replacement requires API level 24
      public override bool ShouldOverrideUrlLoading(WebView view, string url)
      {
        //don't leave the CAPTCHA page, but open links (e.g. privacy policy) in the browser
        if (url != null && url.StartsWith("https://"))
          Util.GotoUrl(view.Context, url);
        return true;
      }
#pragma warning restore CS0672, CS0618
    }
  }
}
#endif
