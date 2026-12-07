using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Phrasia;

/// <summary>Saved generator settings (no passwords – only option values)</summary>
public sealed class GeneratorPreset
{
    public string Name { get; set; } = "";
    public string Lang { get; set; } = "sk-large";
    public string Case { get; set; } = "random";
    public string Separator { get; set; } = "period";
    public string CustomSeparator { get; set; } = "+";
    public string Symbols { get; set; } = "!@#$%^&*-_=+?";
    public string Numbers { get; set; } = "one";
    public int Words { get; set; } = 4;
    public int Digits { get; set; } = 2;
    public int MinLen { get; set; } = 3;
    public int MaxLen { get; set; } = 10;
    public bool Strip { get; set; } = true;
    public bool Unique { get; set; } = true;
    public bool Extra { get; set; }
    public int Variants { get; set; } = 6;

    /// <summary>Only for the "last settings" record: whether Recommended mode was on</summary>
    public bool Recommended { get; set; }

    /// <summary>Returns the preset name (used for display in lists)</summary>
    public override string ToString() => Name;
}

/// <summary>On-disk preset document: saved presets, the last-used settings, and small UI flags</summary>
public sealed class PresetFile
{
    public List<GeneratorPreset> Presets { get; set; } = new();

    /// <summary>Settings at the last app close – restored on next start</summary>
    public GeneratorPreset? Last { get; set; }

    /// <summary>Reveal masked passwords on hover (off by default)</summary>
    public bool HoverReveal { get; set; }

    /// <summary>Ask GitHub at startup whether a newer release exists (on by default)</summary>
    public bool CheckForUpdates { get; set; } = true;

    /// <summary>Update channel: "stable" = published releases, "nightly" = automatic nightly builds (may contain bugs)</summary>
    public string UpdateChannel { get; set; } = AppUpdater.Stable;

    /// <summary>A release the user chose to skip (e.g. "1.22.0"); it is not offered again</summary>
    public string? SkippedVersion { get; set; }

    /// <summary>Color theme: "system" (follow Windows), "light" or "dark"</summary>
    public string Theme { get; set; } = "system";

    /// <summary>Target vault unlock time in seconds (Argon2id), 1–10 s, default 1 s</summary>
    public int UnlockTargetSeconds { get; set; } = 1;

    // Settings window (security & behaviour)

    /// <summary>Lock the vault after this many minutes without keyboard/mouse activity</summary>
    public int AutoLockMinutes { get; set; } = AppSettings.DefaultAutoLockMinutes;

    /// <summary>Clear a copied password from the clipboard after this many seconds</summary>
    public int ClipboardClearSeconds { get; set; } = AppSettings.DefaultClipboardClearSeconds;

    /// <summary>Hide generated passwords after this many minutes without activity</summary>
    public int GeneratorIdleMinutes { get; set; } = AppSettings.DefaultGeneratorIdleMinutes;

    /// <summary>Lock the vault when the window is minimized</summary>
    public bool LockOnMinimize { get; set; } = true;

    /// <summary>When the vault locks, also clear a password Phrasia copied (if it is still on the clipboard)</summary>
    public bool ClearClipboardOnLock { get; set; } = true;

    /// <summary>Exclude the window from screenshots, recording and screen sharing</summary>
    public bool CaptureProtection { get; set; } = true;

    /// <summary>Tab shown at startup: "generator" or "vault"</summary>
    public string StartTab { get; set; } = "generator";

    /// <summary>The vault search also looks into notes</summary>
    public bool SearchNotes { get; set; }

    // password health (used by the item list badges, the editor hint and Analyze)

    /// <summary>A normal account's password below this many bits is "weak"</summary>
    public int WeakBits { get; set; } = AppSettings.DefaultWeakBits;

    /// <summary>A critical account's password below this many bits is "weak"</summary>
    public int CriticalBits { get; set; } = AppSettings.DefaultCriticalBits;

    /// <summary>A password unchanged for longer than this many months is "old" (0 = never)</summary>
    public int OldAfterMonths { get; set; } = AppSettings.DefaultOldAfterMonths;

    // automatic backups of the encrypted vault file

    /// <summary>How many automatic backups to keep (0 = automatic backups off)</summary>
    public int AutoBackupCount { get; set; } = AppSettings.DefaultAutoBackupCount;

    /// <summary>True = at most one automatic backup per day; false = after every change</summary>
    public bool AutoBackupDaily { get; set; } = true;

    /// <summary>Folder for automatic backups (empty = "Backups" next to the vault)</summary>
    public string AutoBackupFolder { get; set; } = "";

    // local encrypted log

    /// <summary>"off", "normal" or "detailed"</summary>
    public string LogLevel { get; set; } = "normal";

    /// <summary>Days of log files kept</summary>
    public int LogKeepDays { get; set; } = AppSettings.DefaultLogKeepDays;

    // advanced (only after explicit consent in the Settings window)

    /// <summary>"Remove Phrasia's safety limits": weak master/export passwords are allowed and "Never" becomes available for auto-lock and clipboard clearing</summary>
    public bool OverrideLimits { get; set; }

    /// <summary>When the removal took effect (shown in Settings and logged)</summary>
    public DateTime? OverrideLimitsConsentedAt { get; set; }

    /// <summary>The removal is temporary: at this moment the limits come back on by themselves (at most <see cref="AppSettings.MaxOverrideMinutes"/> after it took effect or was last extended)</summary>
    public DateTime? OverrideLimitsUntil { get; set; }

    /// <summary>How long the pending removal will last once its countdown ends (chosen in the wizard)</summary>
    public int OverrideLimitsRequestedMinutes { get; set; } = AppSettings.DefaultOverrideMinutes;

    /// <summary>A pending removal (the wizard was completed): the limits are removed automatically <see cref="AppSettings.OverrideCountdownMinutes"/> minutes later unless the user cancels it in the banner</summary>
    public DateTime? OverrideLimitsRequestedAt { get; set; }

    /// <summary>Clamps values read from disk to the choices the Settings window offers (a damaged or hand-edited file must not produce e.g. a 0-minute auto-lock or a clipboard that is never cleared)</summary>
    public void Normalize()
    {
        // "Never" (0) exists only while the safety limits are off – and that is always temporary: once
        // OverrideLimitsUntil has passed (or is implausibly far away, e.g. a hand-edited file) the limits are back
        var now = DateTime.Now;
        if (OverrideLimits && !AppSettings.IsOverrideActive(OverrideLimitsUntil, now)) OverrideLimits = false;
        if (!OverrideLimits) { OverrideLimitsConsentedAt = null; OverrideLimitsUntil = null; }
        OverrideLimitsRequestedMinutes = AppSettings.Nearest(AppSettings.OverrideDurationChoices, OverrideLimitsRequestedMinutes);
        if (OverrideLimits || !AppSettings.IsRequestAlive(OverrideLimitsRequestedAt, now)) OverrideLimitsRequestedAt = null;
        // (turning the limits back on restores the defaults instead of the nearest value)
        AutoLockMinutes = AutoLockMinutes == AppSettings.Never
            ? (OverrideLimits ? AppSettings.Never : AppSettings.DefaultAutoLockMinutes)
            : AppSettings.Nearest(AppSettings.AutoLockChoices, AutoLockMinutes);
        ClipboardClearSeconds = ClipboardClearSeconds == AppSettings.Never
            ? (OverrideLimits ? AppSettings.Never : AppSettings.DefaultClipboardClearSeconds)
            : AppSettings.Nearest(AppSettings.ClipboardChoices, ClipboardClearSeconds);
        GeneratorIdleMinutes = AppSettings.Nearest(AppSettings.GeneratorIdleChoices, GeneratorIdleMinutes);
        Theme = ThemeManager.ToSetting(ThemeManager.Parse(Theme));
        StartTab = StartTab == "vault" ? "vault" : "generator";
        WeakBits = AppSettings.Nearest(AppSettings.WeakBitsChoices, WeakBits);
        CriticalBits = AppSettings.Nearest(AppSettings.CriticalBitsChoices, CriticalBits);
        if (CriticalBits < WeakBits) CriticalBits = AppSettings.CriticalBitsChoices.First(c => c >= WeakBits);
        OldAfterMonths = AppSettings.Nearest(AppSettings.OldAfterMonthsChoices, OldAfterMonths);
        AutoBackupCount = AppSettings.Nearest(AppSettings.AutoBackupCountChoices, AutoBackupCount);
        AutoBackupFolder = (AutoBackupFolder ?? "").Trim();
        LogLevel = LogLevel is "off" or "detailed" ? LogLevel : "normal";
        UpdateChannel = AppUpdater.ParseChannel(UpdateChannel);
        LogKeepDays = AppSettings.Nearest(AppSettings.LogKeepDaysChoices, LogKeepDays);
    }
}

/// <summary>Allowed values and defaults of the Settings window</summary>
public static class AppSettings
{
    /// <summary>How long a removal of the safety limits may last (minutes) – chosen in the wizard or when extending</summary>
    public static readonly int[] OverrideDurationChoices = [15, 60, 240, 1440];
    public const int DefaultOverrideMinutes = 60;
    public static int MaxOverrideMinutes => OverrideDurationChoices[^1];

    /// <summary>"15 minutes", "1 hour", "4 hours", "24 hours"</summary>
    public static string DurationText(int minutes) =>
        minutes < 60 ? $"{minutes} minutes" : minutes == 60 ? "1 hour" : $"{minutes / 60} hours";

    /// <summary>True while a removal is in force: the end is in the future but not further away than the maximum</summary>
    public static bool IsOverrideActive(DateTime? until, DateTime now) =>
        until is { } u && u > now && u <= now.AddMinutes(MaxOverrideMinutes + 5);

    /// <summary>After the wizard, the removal waits this long – with a banner and a Cancel button – before it takes effect</summary>
    public const int OverrideCountdownMinutes = 5;

    /// <summary>A pending removal older than this is dropped (e.g. a file from long ago)</summary>
    public const int OverrideRequestValidDays = 1;

    /// <summary>True if a pending removal exists, is not from the future and is not stale</summary>
    public static bool IsRequestAlive(DateTime? requestedAt, DateTime now) =>
        requestedAt is { } at && at <= now.AddMinutes(1) && now - at < TimeSpan.FromDays(OverrideRequestValidDays);

    /// <summary>Time left before a pending removal takes effect (zero or less = due)</summary>
    public static TimeSpan CountdownLeft(DateTime requestedAt, DateTime now) =>
        requestedAt.AddMinutes(OverrideCountdownMinutes) - now;


    /// <summary>"Never" for auto-lock / clipboard clearing – only with the safety limits off</summary>
    public const int Never = 0;

    public const int DefaultAutoLockMinutes = 5;
    public const int DefaultClipboardClearSeconds = 20;
    public const int DefaultGeneratorIdleMinutes = 3;

    public static readonly int[] AutoLockChoices = [1, 2, 3, 5, 10, 15, 30];
    public static readonly int[] ClipboardChoices = [10, 15, 20, 30, 45, 60, 90];
    public static readonly int[] GeneratorIdleChoices = [1, 2, 3, 5, 10];

    public const int DefaultWeakBits = 60;
    public const int DefaultCriticalBits = 75;
    public const int DefaultOldAfterMonths = 12;
    public const int DefaultAutoBackupCount = 10;
    public const int DefaultLogKeepDays = 30;

    public static readonly int[] WeakBitsChoices = [40, 50, 60, 70, 80];
    public static readonly int[] CriticalBitsChoices = [60, 70, 75, 80, 90, 100];
    public static readonly int[] OldAfterMonthsChoices = [0, 6, 12, 18, 24, 36];
    public static readonly int[] AutoBackupCountChoices = [0, 3, 5, 10, 20, 50];
    public static readonly int[] LogKeepDaysChoices = [7, 14, 30, 90];

    /// <summary>The allowed value closest to <paramref name="value"/> (ties go to the shorter, safer one)</summary>
    public static int Nearest(int[] choices, int value) =>
        choices.OrderBy(c => Math.Abs(c - value)).ThenBy(c => c).First();
}

/// <summary>Persists presets to %APPDATA%\PassphraseGen\presets.dat</summary>
public static class PresetStore
{
    private static string Dir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "PassphraseGen");

    /// <summary>Full path of the encrypted preset file</summary>
    public static string FilePath => Path.Combine(Dir, "presets.dat");
    private static string LegacyJsonPath => Path.Combine(Dir, "presets.json");

    // DPAPI domain separation (not a secret, only distinguishes it from other DPAPI blobs)
    private static readonly byte[] Entropy = "Phrasia | preset store | v2"u8.ToArray();

    /// <summary>Loads and decrypts presets; migrates a legacy plaintext file; returns defaults on any failure</summary>
    public static PresetFile Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var plain = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), Entropy, DataProtectionScope.CurrentUser);
                try
                {
                    var loaded = JsonSerializer.Deserialize<PresetFile>(plain) ?? new PresetFile();
                    loaded.Normalize();
                    return loaded;
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }

            // migrate from the older (unencrypted) version
            if (File.Exists(LegacyJsonPath))
            {
                var file = JsonSerializer.Deserialize<PresetFile>(File.ReadAllText(LegacyJsonPath)) ?? new PresetFile();
                Save(file);
                try { File.Delete(LegacyJsonPath); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                return file;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or CryptographicException)
        {
            // a corrupted/foreign file must not block startup – settings simply are not loaded
        }
        return new PresetFile();
    }

    /// <summary>Encrypts (DPAPI) and atomically writes the preset file; returns false on I/O/crypto failure</summary>
    public static bool Save(PresetFile file)
    {
        try
        {
            Directory.CreateDirectory(Dir);
            var json = JsonSerializer.SerializeToUtf8Bytes(file);
            byte[] prot;
            try { prot = ProtectedData.Protect(json, Entropy, DataProtectionScope.CurrentUser); }
            finally { CryptographicOperations.ZeroMemory(json); }

            var tmp = FilePath + ".tmp";
            File.WriteAllBytes(tmp, prot);
            File.Move(tmp, FilePath, overwrite: true);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return false;
        }
    }
}
