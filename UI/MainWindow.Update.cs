using System.Windows;

namespace Phrasia;

/// <summary>Update check through Velopack: shows a banner when a newer version exists; "Update" downloads it,
/// closes Phrasia through the normal close path and restarts into the new version.</summary>
public partial class MainWindow
{
    private AppUpdate? _update;
    private bool _updateRunning;

    /// <summary>When enabled in Settings, checks GitHub in the background a few seconds after start.</summary>
    private void InitUpdateCheck()
    {
        if (!_presetFile.CheckForUpdates) return;
        if (!AppUpdater.CanUpdate)
        {
            Log.Info("Update check skipped: this copy was not installed by Setup.exe or Portable.zip");
            return;
        }
        _ = CheckForUpdateAsync(TimeSpan.FromSeconds(3));
    }

    /// <summary>Queries GitHub; any failure (offline, proxy, rate limit) is only logged – the app works the same.</summary>
    private async Task CheckForUpdateAsync(TimeSpan delay)
    {
        try
        {
            await Task.Delay(delay);
            var update = await AppUpdater.CheckAsync();
            if (update is null)
            {
                Log.Info("Update check: Phrasia {Version} is up to date", AppVersion);
                return;
            }
            if (update.Version.ToString(3) == _presetFile.SkippedVersion)
            {
                Log.Info("Update check: {Version} available but skipped by the user", update.Version.ToString(3));
                return;
            }
            Log.Info("Update check: {Version} available", update.Version.ToString(3));
            ShowUpdateBanner(update);
        }
        catch (Exception ex)
        {
            Log.Info("Update check skipped: {Reason}", ex.Message); // offline etc. – not an error for the user
        }
    }

    /// <summary>Manual check from Settings › "Check now": works even when the startup check is off, ignores a
    /// skipped version, and always tells the user the result (newer version, up to date, or why it failed).
    /// Messages are shown over <paramref name="owner"/> (the Settings window).</summary>
    internal async Task CheckForUpdatesNowAsync(Window owner)
    {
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
                Log.Info("Manual update check: Phrasia {Version} is up to date", AppVersion);
                UpdateBanner.Visibility = Visibility.Collapsed;
                AppMessageBox.Show(owner, $"You have the latest version of Phrasia ({AppVersion}).", "Check for updates",
                    MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            Log.Info("Manual update check: {Version} available", update.Version.ToString(3));
            ShowUpdateBanner(update);
            var answer = AppMessageBox.Show(owner,
                $"Phrasia {update.Version.ToString(3)} is available – you have {AppVersion}.\n\n" +
                "Download and install it now? Phrasia will close and restart.",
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

    /// <summary>Remembers the offered release and shows the update banner.</summary>
    private void ShowUpdateBanner(AppUpdate update)
    {
        _update = update;
        UpdateText.Text = $"Phrasia {update.Version.ToString(3)} is available – you have {AppVersion}.";
        UpdateBanner.Visibility = Visibility.Visible;
    }

    private async void UpdateInstall_Click(object sender, RoutedEventArgs e)
    {
        if (_update is not null) await InstallUpdateAsync(_update);
    }

    /// <summary>Downloads the update, then closes Phrasia through the normal close path (secrets cleared, settings
    /// saved, vault disposed) and lets the Velopack updater apply it and restart. If closing is refused (a vault
    /// operation is still running) the update is not applied and the user can try again.</summary>
    private async Task InstallUpdateAsync(AppUpdate update)
    {
        if (_updateRunning) return;
        _updateRunning = true;
        UpdateButton.IsEnabled = false;
        string version = update.Version.ToString(3);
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
            if (closed) return; // window already gone – nothing to show it on; the log has the details
            UpdateText.Text = $"Phrasia {version} is available – you have {AppVersion}.";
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

    /// <summary>Remembers the offered version so it is not shown again.</summary>
    private void UpdateSkip_Click(object sender, RoutedEventArgs e)
    {
        if (_update is not null)
        {
            _presetFile.SkippedVersion = _update.Version.ToString(3);
            PresetStore.Save(_presetFile);
        }
        UpdateBanner.Visibility = Visibility.Collapsed;
    }

    /// <summary>Hides the banner until the next start.</summary>
    private void UpdateDismiss_Click(object sender, RoutedEventArgs e) => UpdateBanner.Visibility = Visibility.Collapsed;
}
