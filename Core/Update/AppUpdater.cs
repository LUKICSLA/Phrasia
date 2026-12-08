using Velopack;
using Velopack.Sources;
using VelopackUpdateInfo = Velopack.UpdateInfo;

namespace Phrasia;

/// <summary>A release that Velopack can download and install in place; <see cref="IsDowngrade"/> = older than the installed one (switching from nightly back to stable)</summary>
internal sealed record AppUpdate(string Version, bool IsDowngrade, VelopackUpdateInfo Package)
{
    /// <summary>The manager that found it - download and apply go through the same channel even if the setting changes meanwhile</summary>
    internal UpdateManager Manager { get; init; } = null!;
}

/// <summary>
/// In-place updates through Velopack from the releases of github.com/LUKICSLA/Phrasia.
/// Channels: stable = published releases (Velopack channel "win", releases.win.json),
/// nightly = automatic nightly builds (Velopack channel "nightly", GitHub pre-releases with releases.nightly.json)
/// </summary>
internal static class AppUpdater
{
    public const string RepositoryUrl = "https://github.com/LUKICSLA/Phrasia";

    /// <summary>Release list on GitHub (for copies that cannot update themselves)</summary>
    public const string ReleasesPage = RepositoryUrl + "/releases";

    public const string Stable = "stable";
    public const string Nightly = "nightly";

    /// <summary>Velopack's default channel on Windows - the one stable releases are packed into</summary>
    private const string StableVelopackChannel = "win";

    private static readonly object Gate = new();
    private static UpdateManager? _manager;
    private static bool _created;
    private static string _channel = Stable;

    /// <summary>"stable" or "nightly"</summary>
    public static string Channel
    {
        get { lock (Gate) return _channel; }
    }

    /// <summary>Normalizes a stored value to "stable" or "nightly"</summary>
    public static string ParseChannel(string? value) =>
        string.Equals(value?.Trim(), Nightly, StringComparison.OrdinalIgnoreCase) ? Nightly : Stable;

    /// <summary>Selects the channel used by the next check (the manager is recreated)</summary>
    public static void SetChannel(string? channel)
    {
        string c = ParseChannel(channel);
        lock (Gate)
        {
            if (_created && c == _channel) return;
            _channel = c;
            _manager = CreateManager(c);
            _created = true;
        }
    }

    private static UpdateManager? Manager
    {
        get
        {
            lock (Gate)
            {
                if (!_created) { _manager = CreateManager(_channel); _created = true; }
                return _manager;
            }
        }
    }

    private static UpdateManager? CreateManager(string channel)
    {
        bool nightly = channel == Nightly;
        var options = new UpdateOptions
        {
            // always explicit, so a copy installed from one channel can switch to the other
            ExplicitChannel = nightly ? Nightly : StableVelopackChannel,
            // back from nightly to stable: the newest stable version is usually lower than the nightly one
            AllowVersionDowngrade = !nightly,
        };
        try
        {
            return new UpdateManager(new GithubSource(RepositoryUrl, accessToken: null, prerelease: nightly), options);
        }
        catch (Exception)
        {
            return null; // not a Velopack package (e.g. a debug build run from bin\)
        }
    }

    /// <summary>True when this copy came from Setup.exe or Portable.zip and can update itself</summary>
    public static bool CanUpdate => Manager?.IsInstalled == true;

    /// <summary>Returns the release to switch to (newer, or older stable when coming back from nightly), or null when this version is current</summary>
    public static async Task<AppUpdate?> CheckAsync()
    {
        var mgr = Manager;
        if (mgr is null || !mgr.IsInstalled) return null;

        var package = await mgr.CheckForUpdatesAsync().ConfigureAwait(false);
        if (package is null) return null;

        return new AppUpdate(package.TargetFullRelease.Version.ToString(), package.IsDowngrade, package) { Manager = mgr };
    }

    /// <summary>Downloads the update package (delta when possible) and keeps its release notes for the "What's new" window after the restart; <paramref name="progress"/> gets 0–100</summary>
    public static async Task DownloadAsync(AppUpdate update, Action<int> progress, CancellationToken cancel = default)
    {
        await update.Manager.DownloadUpdatesAsync(update.Package, progress, cancelToken: cancel).ConfigureAwait(false);
        ReleaseNotes.SavePending(update.Package);
    }

    /// <summary>Starts the Velopack updater, which waits for this process to exit, applies the downloaded update and restarts Phrasia</summary>
    public static void ApplyOnExit(AppUpdate update) =>
        update.Manager.WaitExitThenApplyUpdates(update.Package.TargetFullRelease, silent: false, restart: true);
}
