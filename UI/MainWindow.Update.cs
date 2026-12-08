using System.Windows;
using System.Windows.Threading;

namespace Phrasia;

/// <summary>Update check through Velopack: shows a banner when a newer version exists; "Update" downloads it, closes Phrasia through the normal close path and restarts into the new version</summary>
public partial class MainWindow
{
    private AppUpdate? _update;
    private bool _updateRunning;

    /// <summary>When enabled in Settings, checks GitHub in the background a few seconds after start</summary>
    private void InitUpdateCheck()
    {
        // first start after an update: show the release notes once the window is up
        Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(ShowWhatsNew));
        AppUpdater.SetChannel(_presetFile.UpdateChannel);
        if (!_presetFile.CheckForUpdates) return;
        if (!AppUpdater.CanUpdate)
        {
            Log.Info("Update check skipped: this copy was not installed by Setup.exe or Portable.zip");
            return;
        }
        _ = CheckForUpdateAsync(TimeSpan.FromSeconds(3));
    }

    /// <summary>Theme keys for the "What's new" window</summary>
    private static readonly WhatsNewTheme WhatsNewLook = new(
        Background: "WindowBrush", Surface: "SurfaceBrush", Border: "LineBrush",
        Text: "TextBrush", Muted: "MutedBrush", Link: "AccentBrush",
        PrimaryButtonStyle: "PrimaryButton", SecondaryButtonStyle: "SecondaryButton");

    /// <summary>After an update: the automatically generated release notes of the new version (shown once)</summary>
    private void ShowWhatsNew()
    {
        if (ReleaseNotes.TakeForStartup() is not { } info) return;
        Log.Info("Update: showing release notes {Previous} -> {Version}", info.PreviousVersion ?? "?", info.Version);
        WhatsNewWindow.ShowFor(this, AppName, info, WhatsNewLook, AppUpdater.RepositoryUrl);
    }

    /// <summary>"What's new" (footer link, Settings › Updates & logs): the release notes of the running version, any time</summary>
    internal void ShowReleaseNotes(Window owner)
    {
        if (ReleaseNotes.ForCurrentVersion() is { } info)
        {
            WhatsNewWindow.ShowFor(owner, AppName, info, WhatsNewLook, AppUpdater.RepositoryUrl);
            return;
        }
        var open = AppMessageBox.Show(owner,
            $"Phrasia {AppVersion}\n\nRelease notes are part of the copies installed with Phrasia-win-Setup.exe or Phrasia-win-Portable.zip – " +
            "this copy has none.\n\nOpen the releases page on GitHub?",
            "What's new", MessageBoxButton.YesNo, MessageBoxImage.Information, MessageBoxResult.Yes);
        if (open == MessageBoxResult.Yes) OpenUrl(AppUpdater.ReleasesPage);
    }

    private void OpenWhatsNew_Click(object sender, RoutedEventArgs e) => ShowReleaseNotes(this);

    /// <summary>Queries GitHub; any failure (offline, proxy, rate limit) is only logged – the app works the same</summary>
    private async Task CheckForUpdateAsync(TimeSpan delay)
    {
        try
        {
            await Task.Delay(delay);
            var update = await AppUpdater.CheckAsync();
            if (update is null)
            {
                Log.Info("Update check ({Channel}): Phrasia {Version} is up to date", AppUpdater.Channel, AppVersion);
                return;
            }
            if (update.Version == _presetFile.SkippedVersion)
            {
                Log.Info("Update check ({Channel}): {Version} available but skipped by the user", AppUpdater.Channel, update.Version);
                return;
            }
            Log.Info("Update check ({Channel}): {Version} available{Downgrade}", AppUpdater.Channel, update.Version,
                update.IsDowngrade ? " (older than the installed version)" : "");
            ShowUpdateBanner(update);
        }
        catch (Exception ex)
        {
            Log.Info("Update check skipped: {Reason}", ex.Message); // offline etc
        }
    }

    /// <summary>Manual check from Settings -> "Check now": works even when the startup check is off, ignores a skipped version, and always tells the user the result (newer version, up to date, or why it failed); <paramref name="channel"/> = the channel selected in Settings (may not be saved yet)</summary>
    internal async Task CheckForUpdatesNowAsync(Window owner, string? channel = null)
    {
        AppUpdater.SetChannel(channel ?? _presetFile.UpdateChannel);
        if (!AppUpdater.CanUpdate)
        {
            var open = AppMessageBox.Show(owner,
                "This copy of Phrasia was not installed with Phrasia-win-Setup.exe or Phrasia-win-Portable.zip, " +
                "so it cannot update itself.\n\nOpen the releases page on GitHub?",
                "Check for updates", MessageBoxButton.YesNo, MessageBoxImage.Information, MessageBoxResult.Yes);
            if (open == MessageBoxResult.Yes) OpenUrl(AppUpdater.ReleasesPage);
            return;
        }
        try
        {
            var update = await AppUpdater.CheckAsync();
            if (update is null)
            {
                Log.Info("Manual update check ({Channel}): Phrasia {Version} is up to date", AppUpdater.Channel, AppVersion);
                UpdateBanner.Visibility = Visibility.Collapsed;
                AppMessageBox.Show(owner, $"You have the latest {AppUpdater.Channel} version of Phrasia ({AppVersion}).", "Check for updates",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            Log.Info("Manual update check ({Channel}): {Version} available", AppUpdater.Channel, update.Version);
            ShowUpdateBanner(update);
            string question = update.IsDowngrade
                ? $"The {AppUpdater.Channel} channel has Phrasia {update.Version}, which is older than yours ({AppVersion}).\n\n" +
                  "Switch to it now? Phrasia will close and restart. If the newer build changed the vault format, " +
                  "the older version may not open the vault – keep a backup."
                : $"Phrasia {update.Version} ({AppUpdater.Channel}) is available – you have {AppVersion}.\n\n" +
                  "Download and install it now? Phrasia will close and restart.";
            var answer = AppMessageBox.Show(owner, question,
                "Check for updates", MessageBoxButton.YesNo, MessageBoxImage.Information, MessageBoxResult.Yes);
            if (answer != MessageBoxResult.Yes) return;
            owner.Close(); // the Settings window must not stay open while the main window closes
            await InstallUpdateAsync(update);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Log.Info("Manual update check failed: {Reason}", ex.Message);
            AppMessageBox.Show(owner,
                "Could not reach GitHub to check for updates. Check your internet connection and try again.\n\n" + ex.Message,
                "Check for updates", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    /// <summary>Banner text: a newer version, or an older stable one after switching back from nightly</summary>
    private static string OfferText(AppUpdate update) => update.IsDowngrade
        ? $"Stable Phrasia {update.Version} is available – you have the nightly {AppVersion}. Update switches back to stable."
        : AppUpdater.Channel == AppUpdater.Nightly
            ? $"Nightly Phrasia {update.Version} is available – you have {AppVersion}."
            : $"Phrasia {update.Version} is available – you have {AppVersion}.";

    /// <summary>Remembers the offered release and shows the update banner</summary>
    private void ShowUpdateBanner(AppUpdate update)
    {
        _update = update;
        UpdateText.Text = OfferText(update);
        UpdateBanner.Visibility = Visibility.Visible;
    }

    private async void UpdateInstall_Click(object sender, RoutedEventArgs e)
    {
        if (_update is not null) await InstallUpdateAsync(_update);
    }

    /// <summary>Downloads the update, then closes Phrasia through the normal close path (secrets cleared, settings saved, vault disposed) and lets the Velopack updater apply it and restart</summary>
    private async Task InstallUpdateAsync(AppUpdate update)
    {
        if (_updateRunning) return;
        _updateRunning = true;
        UpdateButton.IsEnabled = false;
        string version = update.Version;
        bool closed = false;
        try
        {
            Log.Info("Update: downloading {Version}", version);
            await AppUpdater.DownloadAsync(update, p =>
                Dispatcher.BeginInvoke(() => UpdateText.Text = $"Downloading Phrasia {version}… {p} %"));

            UpdateText.Text = $"Phrasia {version} is ready – restarting…";
            Closed += (_, _) => closed = true;
            Close(); // Window_Closing may cancel (vault busy)
            if (!closed)
            {
                UpdateText.Text = $"Phrasia {version} is downloaded – click Update again once the vault operation finishes.";
                return;
            }
            Log.Info("Update: applying {Version} and restarting", version);
            AppUpdater.ApplyOnExit(update);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Log.Error(ex, "Update to {Version} failed", version);
            if (closed) return; // window already gone
            UpdateText.Text = OfferText(update);
            AppMessageBox.Show(this, "The update could not be downloaded or installed:\n" + ex.Message +
                "\n\nYou can download it manually from the GitHub releases page.", "Update",
                MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            _updateRunning = false;
            UpdateButton.IsEnabled = true;
        }
    }

    /// <summary>Remembers the offered version so it is not shown again</summary>
    private void UpdateSkip_Click(object sender, RoutedEventArgs e)
    {
        if (_update is not null)
        {
            _presetFile.SkippedVersion = _update.Version;
            PresetStore.Save(_presetFile);
        }
        UpdateBanner.Visibility = Visibility.Collapsed;
    }

    /// <summary>Hides the banner until the next start</summary>
    private void UpdateDismiss_Click(object sender, RoutedEventArgs e) => UpdateBanner.Visibility = Visibility.Collapsed;
}
