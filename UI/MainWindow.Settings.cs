using System.IO;
using System.Windows;
using System.Windows.Threading;

namespace Phrasia;

/// <summary>The Settings window and applying its values</summary>
public partial class MainWindow
{
    private bool _autoBackupWarned; // show a failed automatic backup only once per session
    private bool _settingsOpen;      // a pending removal of the limits waits while the Settings window is open
    private DispatcherTimer? _limitsTimer;

    /// <summary>Opens the Settings window (header button or Ctrl+,) and applies the saved values</summary>
    private void OpenSettings_Click(object sender, RoutedEventArgs e)
    {
        var before = SettingsValues.From(_presetFile);
        var dlg = new SettingsDialog(this, SettingsValues.From(_presetFile));
        bool saved;
        _settingsOpen = true;
        try { saved = dlg.ShowDialog() == true; }
        finally { _settingsOpen = false; }
        if (!saved)
        {
            AppUpdater.SetChannel(_presetFile.UpdateChannel); // "Check now" may have tried the other channel
            UpdateLimitsCountdown();
            return;
        }

        var after = dlg.Values;
        after.CopyTo(_presetFile);
        // a new removal request: the countdown starts now, when the banner appears (not when the wizard finished)
        if (_presetFile.OverrideLimitsRequestedAt is not null && before.OverrideLimitsRequestedAt is null)
        {
            _presetFile.OverrideLimitsRequestedAt = DateTime.Now;
            Log.Warn("Removal of the safety limits requested – takes effect in {Minutes} min unless cancelled", AppSettings.OverrideCountdownMinutes);
        }
        else if (_presetFile.OverrideLimitsRequestedAt is null && before.OverrideLimitsRequestedAt is not null && !_presetFile.OverrideLimits)
            Log.Info("Pending removal of the safety limits cancelled in Settings");
        if (before.OverrideLimits != _presetFile.OverrideLimits)
        {
            if (_presetFile.OverrideLimits)
                Log.Warn("Safety limits REMOVED by the user, until {Until}", _presetFile.OverrideLimitsUntil);
            else
                Log.Info("Safety limits restored");
        }
        if (!PresetStore.Save(_presetFile))
            AppMessageBox.Show(this, "The settings apply now, but could not be saved for the next start.",
                "Settings", MessageBoxButton.OK, MessageBoxImage.Warning);

        ApplySettings();
        if (before.Theme != after.Theme) ThemeManager.Apply(ThemeManager.Parse(after.Theme));
        if (before.LogLevel != after.LogLevel || before.LogKeepDays != after.LogKeepDays)
            Logging.Configure(after.LogLevel, after.LogKeepDays);
        AppUpdater.SetChannel(_presetFile.UpdateChannel);
        bool channelChanged = before.UpdateChannel != _presetFile.UpdateChannel;
        if (channelChanged)
        {
            Log.Info("Update channel changed to {Channel}", _presetFile.UpdateChannel);
            UpdateBanner.Visibility = Visibility.Collapsed; // the offered release belongs to the old channel
            _update = null;
        }
        if (!after.CheckForUpdates) UpdateBanner.Visibility = Visibility.Collapsed;
        else if (channelChanged || !before.CheckForUpdates || (before.SkippedVersion is not null && after.SkippedVersion is null))
            _ = CheckForUpdateAsync(TimeSpan.Zero);
        if (_vault is not null && (before.AutoBackupCount != after.AutoBackupCount || before.AutoBackupFolder != after.AutoBackupFolder
                                   || before.AutoBackupDaily != after.AutoBackupDaily))
        {
            _autoBackupWarned = false;
            RunAutoBackup();
        }

        Log.Info("Settings saved: auto-lock {AutoLock} min, lock on minimize {Minimize}, clipboard {Clipboard} s, " +
                 "clear on lock {ClearOnLock}, capture protection {Capture}, generator idle {Idle} min, hover reveal {Hover}, " +
                 "weak < {Weak}/{Critical} bits, old after {Old} months, auto-backups {Backups} ({When}), start tab {Tab}, " +
                 "search notes {Notes}, theme {Theme}, update check {Updates} ({Channel}), log {Level}/{Days} d",
            after.AutoLockMinutes, after.LockOnMinimize, after.ClipboardClearSeconds, after.ClearClipboardOnLock,
            after.CaptureProtection, after.GeneratorIdleMinutes, after.HoverReveal, after.WeakBits, after.CriticalBits,
            after.OldAfterMonths, after.AutoBackupCount, after.AutoBackupDaily ? "daily" : "every change", after.StartTab,
            after.SearchNotes, after.Theme, after.CheckForUpdates, _presetFile.UpdateChannel, after.LogLevel, after.LogKeepDays);
        ShowStatus("Settings saved ✓");
        if (_vault is not null) ShowEntryStatus("Settings saved ✓");
    }

    /// <summary>Applies the stored settings to the running window: timers, screen-capture protection, hover reveal, password-health thresholds and the vault list</summary>
    private void ApplySettings()
    {
        // "Never" (only with the safety limits off): the longest interval a DispatcherTimer allows (~24.8 days)
        var never = TimeSpan.FromMilliseconds(int.MaxValue);
        _autoLockTimer.Interval = AutoLockMinutes == AppSettings.Never ? never : TimeSpan.FromMinutes(AutoLockMinutes);
        _clipboardTimer.Interval = ClipboardClearSeconds == AppSettings.Never ? never : TimeSpan.FromSeconds(ClipboardClearSeconds);
        MasterPasswordPolicy.AllowWeak = _presetFile.OverrideLimits;
        UpdateLimitsCountdown();
        // a constant reminder while the limits are off
        Title = $"{AppName} {AppVersion}" + (_presetFile.OverrideLimits && _presetFile.OverrideLimitsUntil is { } until
            ? $"  –  ⚠ safety limits OFF until {until:t}"
            : "");
        _generatorIdleTimer.Interval = TimeSpan.FromMinutes(GeneratorIdleMinutes);

        // restart running countdowns so a shorter delay takes effect right away
        if (_autoLockTimer.IsEnabled) { _autoLockTimer.Stop(); _autoLockTimer.Start(); }
        if (_generatorIdleTimer.IsEnabled) { _generatorIdleTimer.Stop(); _generatorIdleTimer.Start(); }
        if (_clipboardTimer.IsEnabled) { _clipboardTimer.Stop(); _clipboardTimer.Start(); }

        ApplyCaptureProtection(_presetFile.CaptureProtection);
        ApplyHoverReveal();

        VaultAnalyzer.WeakBits = _presetFile.WeakBits;
        VaultAnalyzer.CriticalBits = _presetFile.CriticalBits;
        VaultAnalyzer.OldAfterMonths = _presetFile.OldAfterMonths;
        VaultHealthText.ToolTip = $"Reused = the same password in more than one item. Weak = estimated strength under " +
                                  $"{_presetFile.WeakBits} bits ({_presetFile.CriticalBits} bits for critical accounts).";
        CopyButton.ToolTip = $"Copy (Ctrl+C) – {ClipboardClearText}";
        CriticalCheck.ToolTip = $"Highlighted in the list, shown first, and needs a stronger password ({_presetFile.CriticalBits}+ bits)";
        SearchBox.ToolTip = _presetFile.SearchNotes
            ? "Search by title, username, website or notes"
            : "Search by title, username or website";

        if (_vault is not null && !IsVaultBusy)
        {
            RefreshList(EntriesList.SelectedItem as VaultEntry); // new thresholds → badges, new search scope
            UpdateEntryPasswordInfo();
        }
    }

    // Removal countdown (banner)

    /// <summary>At startup: a removal that was still counting down when Phrasia closed starts its countdown again, so the user always sees the banner for the full time before the limits go</summary>
    private void RestartPendingRemovalCountdown()
    {
        if (_presetFile.OverrideLimits || _presetFile.OverrideLimitsRequestedAt is null) return;
        _presetFile.OverrideLimitsRequestedAt = DateTime.Now;
        PresetStore.Save(_presetFile);
        Log.Info("Pending removal of the safety limits: countdown restarted after start");
        UpdateLimitsCountdown();
    }

    /// <summary>True while the banner counts down a saved removal (the Settings window shows it as pending)</summary>
    internal bool IsRemovalCountingDown => !_presetFile.OverrideLimits && _presetFile.OverrideLimitsRequestedAt is not null;

    /// <summary>The banner: a pending removal counts down (Cancel), an active removal shows the time left until the limits come back (Extend… / Turn back on)</summary>
    private void UpdateLimitsCountdown()
    {
        bool pending = IsRemovalCountingDown;
        bool active = _presetFile.OverrideLimits;
        if (!pending && !active)
        {
            _limitsTimer?.Stop();
            LimitsBanner.Visibility = Visibility.Collapsed;
            return;
        }
        if (_limitsTimer is null)
        {
            _limitsTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _limitsTimer.Tick += (_, _) => LimitsCountdownTick();
        }
        LimitsCancelButton.Visibility = pending ? Visibility.Visible : Visibility.Collapsed;
        LimitsExtendButton.Visibility = LimitsRestoreButton.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
        LimitsBanner.Visibility = Visibility.Visible;
        LimitsCountdownTick();
        _limitsTimer.Start();
    }

    private void LimitsCountdownTick()
    {
        var now = DateTime.Now;
        if (_presetFile.OverrideLimits)
        {
            // active: always temporary – count down to the automatic return of the limits
            var left = (_presetFile.OverrideLimitsUntil ?? now) - now;
            if (left > TimeSpan.Zero)
            {
                LimitsBannerText.Text = $"Safety limits are OFF – they come back on by themselves in {FormatLeft(left)} " +
                                        $"(at {_presetFile.OverrideLimitsUntil:t}). To keep them off longer, extend it deliberately.";
                return;
            }
            if (_settingsOpen) { LimitsBannerText.Text = "The safety limits come back on as soon as the Settings window closes."; return; }
            RestoreLimits(automatically: true);
            return;
        }
        if (_presetFile.OverrideLimitsRequestedAt is not { } at) { UpdateLimitsCountdown(); return; }
        var wait = AppSettings.CountdownLeft(at, now);
        if (wait > TimeSpan.Zero)
        {
            LimitsBannerText.Text = $"The safety limits will be removed in {wait:m\\:ss} for {AppSettings.DurationText(_presetFile.OverrideLimitsRequestedMinutes)}. " +
                                    "Until then you can still cancel.";
            return;
        }
        if (_settingsOpen)
        {
            LimitsBannerText.Text = "The safety limits will be removed as soon as the Settings window closes – unless you cancel.";
            return;
        }
        ActivateLimitsRemoval();
    }

    private static string FormatLeft(TimeSpan t) =>
        t.TotalHours >= 1 ? $"{(int)t.TotalHours}:{t.Minutes:00}:{t.Seconds:00}" : $"{t.Minutes}:{t.Seconds:00}";

    /// <summary>The countdown ran out without being cancelled: the limits are off for the chosen time only</summary>
    private void ActivateLimitsRemoval()
    {
        var now = DateTime.Now;
        _presetFile.OverrideLimits = true;
        _presetFile.OverrideLimitsConsentedAt = now;
        _presetFile.OverrideLimitsUntil = now.AddMinutes(_presetFile.OverrideLimitsRequestedMinutes);
        _presetFile.OverrideLimitsRequestedAt = null;
        PresetStore.Save(_presetFile);
        Log.Warn("Safety limits REMOVED after the countdown, until {Until}", _presetFile.OverrideLimitsUntil);
        ApplySettings();
        ShowStatus("The safety limits are now off – temporarily");
        if (_vault is not null) ShowEntryStatus($"The safety limits are off until {_presetFile.OverrideLimitsUntil:t}.", error: true);
    }

    /// <summary>Turns the limits back on – by the user, or automatically when the time is up</summary>
    private void RestoreLimits(bool automatically)
    {
        _presetFile.OverrideLimits = false;
        _presetFile.Normalize(); // clears the end time and turns "Never" back into the defaults
        PresetStore.Save(_presetFile);
        if (automatically) Log.Info("Safety limits back on automatically (the temporary removal ended)");
        else Log.Info("Safety limits turned back on by the user");
        ApplySettings();
        string msg = automatically ? "The time is up – the safety limits are back on ✓" : "The safety limits are back on ✓";
        ShowStatus(msg);
        if (_vault is not null) ShowEntryStatus(msg);
    }

    private void LimitsRestore_Click(object sender, RoutedEventArgs e) => RestoreLimits(automatically: false);

    /// <summary>Keeping the limits off longer is a deliberate act: master password and PIM (an existing vault must be unlocked), a new code and a new duration – at most 24 hours from now, never added to the time left</summary>
    private void LimitsExtend_Click(object sender, RoutedEventArgs e)
    {
        if (!_presetFile.OverrideLimits) return;
        if (VaultStateForConsent == ConsentVaultState.Locked)
        {
            AppMessageBox.Show(this, "Unlock the vault first – extending needs your master password and PIM.",
                "Extend", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        var dlg = new LimitsConsentDialog(this, this, extend: true);
        bool ok;
        _settingsOpen = true; // the automatic return waits until this window is closed
        try { ok = dlg.ShowDialog() == true; }
        finally { _settingsOpen = false; }
        if (!ok || !_presetFile.OverrideLimits) { LimitsCountdownTick(); return; }
        _presetFile.OverrideLimitsUntil = DateTime.Now.AddMinutes(dlg.SelectedMinutes);
        PresetStore.Save(_presetFile);
        Log.Warn("Temporary removal of the safety limits extended until {Until}", _presetFile.OverrideLimitsUntil);
        ApplySettings();
        ShowStatus($"Extended – the safety limits come back on at {_presetFile.OverrideLimitsUntil:t}");
    }

    private void LimitsCancel_Click(object sender, RoutedEventArgs e)
    {
        _presetFile.OverrideLimitsRequestedAt = null;
        PresetStore.Save(_presetFile);
        Log.Info("Pending removal of the safety limits cancelled in the banner");
        UpdateLimitsCountdown();
        ShowStatus("Cancelled – the safety limits stay on ✓");
        if (_vault is not null) ShowEntryStatus("Cancelled – the safety limits stay on ✓");
    }

    private void LimitsBannerHelp_Click(object sender, RoutedEventArgs e) => ShowHelp("settings#advanced");

    // Consent wizard support (Settings -> Advanced)

    /// <summary>Whether a vault exists and is open – the wizard asks for the master password when it is</summary>
    internal ConsentVaultState VaultStateForConsent =>
        _vault is not null ? ConsentVaultState.Unlocked
        : File.Exists(Vault.DefaultPath) ? ConsentVaultState.Locked
        : ConsentVaultState.NoVault;

    /// <summary>True if the open vault uses a PIM – the wizard then asks for it too</summary>
    internal bool VaultUsesPimForConsent => _vault?.UsesPim == true;

    /// <summary>Checks the master password for the consent wizard</summary>
    internal async Task<bool?> VerifyMasterPasswordForConsentAsync(string password, int? pim)
    {
        var vault = _vault;
        if (vault is null || IsVaultBusy) return null;
        bool ok;
        try
        {
            // a wrong PIM fails like a wrong password (without saying which one was wrong)
            ok = await RunVaultOperationAsync(() => (pim is null || vault.PimMatches(pim.Value)) & vault.VerifyPassword(password));
        }
        catch (ObjectDisposedException) { return null; }
        if (ok) return true;

        _throttle.RegisterFailure();
        Log.Warn("Wrong master password while removing the safety limits");
        if (_throttle.RemainingLockout > TimeSpan.Zero)
        {
            LockVault("Wrong master password while removing the safety limits – the vault was locked.");
            return null;
        }
        return false;
    }

    /// <summary>"cleared from the clipboard in 20 s" – or a warning when clearing is set to Never</summary>
    private string ClipboardClearText => ClipboardClearSeconds == AppSettings.Never
        ? "NOT cleared from the clipboard automatically – safety limits are off"
        : $"cleared from the clipboard in {ClipboardClearSeconds} s";

    /// <summary>Makes an automatic backup of the vault file when one is due (Settings -> Backups)</summary>
    private void RunAutoBackup()
    {
        if (_vault is null || _presetFile.AutoBackupCount <= 0) return;
        try
        {
            var created = AutoBackup.RunIfDue(_vault.FilePath, _presetFile);
            if (created is not null) Log.Info("Automatic vault backup created (keeping {Count})", _presetFile.AutoBackupCount);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Log.Warn("Automatic vault backup failed: {Error}", ex.Message);
            if (_autoBackupWarned) return;
            _autoBackupWarned = true;
            ShowEntryStatus("Automatic backup failed – check the folder in Settings › Backups.", error: true);
        }
    }
}

/// <summary>Vault state as seen by the consent wizard</summary>
internal enum ConsentVaultState { NoVault, Locked, Unlocked }
