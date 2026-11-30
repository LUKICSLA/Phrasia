using Velopack;
using Velopack.Sources;
using VelopackUpdateInfo = Velopack.UpdateInfo;

namespace Phrasia;

/// <summary>A newer release that Velopack can download and install in place.</summary>
internal sealed record AppUpdate(Version Version, VelopackUpdateInfo Package);

/// <summary>
/// In-place updates through Velopack, reading the releases of github.com/LUKICSLA/Phrasia (the releases.win.json
/// that "vpk upload" attaches to each release). The only data sent is ordinary HTTPS requests to GitHub –
/// nothing about the user or the vault. Nothing is downloaded or applied without the user clicking "Update".
/// Works only in a copy installed by Phrasia-win-Setup.exe or extracted from Phrasia-win-Portable.zip.
/// </summary>
internal static class AppUpdater
{
    public const string RepositoryUrl = "https://github.com/LUKICSLA/Phrasia";

    /// <summary>Release list on GitHub (for copies that cannot update themselves).</summary>
    public const string ReleasesPage = RepositoryUrl + "/releases";

    private static readonly Lazy<UpdateManager?> LazyManager = new(CreateManager);

    private static UpdateManager? CreateManager()
    {
        try
        {
            return new UpdateManager(new GithubSource(RepositoryUrl, accessToken: null, prerelease: false));
        }
        catch (Exception)
        {
            return null; // not a Velopack package (e.g. a debug build run from bin\)
        }
    }

    /// <summary>True when this copy came from Setup.exe or Portable.zip and can update itself.</summary>
    public static bool CanUpdate => LazyManager.Value?.IsInstalled == true;

    /// <summary>Returns the newer release, or null when this version is current.</summary>
    public static async Task<AppUpdate?> CheckAsync()
    {
        var mgr = LazyManager.Value;
        if (mgr is null || !mgr.IsInstalled) return null;

        var package = await mgr.CheckForUpdatesAsync().ConfigureAwait(false);
        if (package is null) return null;

        var v = package.TargetFullRelease.Version;
        return new AppUpdate(new Version(v.Major, v.Minor, v.Patch), package);
    }

    /// <summary>Downloads the update package (delta when possible); <paramref name="progress"/> gets 0–100.</summary>
    public static Task DownloadAsync(AppUpdate update, Action<int> progress, CancellationToken cancel = default) =>
        LazyManager.Value!.DownloadUpdatesAsync(update.Package, progress, cancelToken: cancel);

    /// <summary>Starts the Velopack updater, which waits for this process to exit, applies the downloaded
    /// update and restarts Phrasia. The caller must then shut the app down normally.</summary>
    public static void ApplyOnExit(AppUpdate update) =>
        LazyManager.Value!.WaitExitThenApplyUpdates(update.Package.TargetFullRelease, silent: false, restart: true);
}
