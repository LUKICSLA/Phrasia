using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Phrasia;

/// <summary>Column layout of an unencrypted CSV export – chosen to match what the target app imports</summary>
public enum CsvExportFormat
{
    /// <summary>title,username,password,url,notes – KeePass / KeePassXC (column mapping), Proton Pass, 1Password, Phrasia</summary>
    Generic,
    /// <summary>Bitwarden's own CSV layout (folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp)</summary>
    Bitwarden,
    /// <summary>name,url,username,password,note – Chrome, Edge, Brave, Opera and Firefox password import</summary>
    Browser,
}

/// <summary>UNENCRYPTED CSV export – only for moving to another password manager</summary>
public static class VaultCsvExport
{
    public const string FileFilter = "CSV file – NOT encrypted (*.csv)|*.csv";

    /// <summary>Header and one row per item for the chosen layout</summary>
    internal static IEnumerable<string[]> Rows(IEnumerable<VaultEntry> entries, CsvExportFormat format)
    {
        switch (format)
        {
            case CsvExportFormat.Bitwarden:
                yield return ["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"];
                foreach (var e in entries)
                    yield return ["", e.Critical ? "1" : "", "login", e.Title, e.Note, "", "0", e.Url, e.Username, e.Password, ""];
                break;
            case CsvExportFormat.Browser:
                yield return ["name", "url", "username", "password", "note"];
                foreach (var e in entries)
                    yield return [e.Title, e.Url, e.Username, e.Password, e.Note];
                break;
            default:
                yield return ["title", "username", "password", "url", "notes"];
                foreach (var e in entries)
                    yield return [e.Title, e.Username, e.Password, e.Url, e.Note];
                break;
        }
    }

    /// <summary>Writes the CSV (UTF-8 without BOM, CRLF rows, RFC 4180 quoting) atomically</summary>
    public static void Write(string path, IEnumerable<VaultEntry> entries, CsvExportFormat format)
    {
        var sb = new StringBuilder();
        foreach (var row in Rows(entries, format))
        {
            for (int i = 0; i < row.Length; i++)
            {
                if (i > 0) sb.Append(',');
                AppendField(sb, row[i] ?? "");
            }
            sb.Append("\r\n");
        }

        // best effort: the text passes through managed strings, but the byte buffer is wiped after writing
        var bytes = new UTF8Encoding(false).GetBytes(sb.ToString());
        sb.Clear();
        try { DurableFile.WriteAllBytes(path, bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>Quotes a field when it contains a comma, quote, CR/LF or leading/trailing spaces</summary>
    private static void AppendField(StringBuilder sb, string value)
    {
        bool quote = value.IndexOfAny([',', '"', '\r', '\n']) >= 0
                     || (value.Length > 0 && (char.IsWhiteSpace(value[0]) || char.IsWhiteSpace(value[^1])));
        if (!quote) { sb.Append(value); return; }
        sb.Append('"').Append(value.Replace("\"", "\"\"")).Append('"');
    }

    /// <summary>Name of the cloud service if <paramref name="path"/> is inside a folder that is commonly synced to the cloud (OneDrive, Dropbox, Google Drive, iCloud, Box, pCloud, MEGA, Nextcloud, Proton Drive…), otherwise null</summary>
    public static string? CloudFolderOf(string path)
    {
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return null; }

        foreach (var variable in new[] { "OneDrive", "OneDriveConsumer", "OneDriveCommercial" })
        {
            var root = Environment.GetEnvironmentVariable(variable);
            if (!string.IsNullOrWhiteSpace(root) && IsUnder(full, root)) return "OneDrive";
        }

        var markers = new (string Segment, string Name)[]
        {
            ("OneDrive", "OneDrive"), ("Dropbox", "Dropbox"), ("Google Drive", "Google Drive"), ("GoogleDrive", "Google Drive"),
            ("My Drive", "Google Drive"), ("iCloudDrive", "iCloud"), ("iCloud Drive", "iCloud"), ("Box", "Box"),
            ("Box Sync", "Box"), ("pCloudDrive", "pCloud"), ("pCloud Drive", "pCloud"), ("MEGA", "MEGA"),
            ("MEGAsync", "MEGA"), ("Nextcloud", "Nextcloud"), ("ownCloud", "ownCloud"), ("Proton Drive", "Proton Drive"),
            ("Yandex.Disk", "Yandex Disk"),
        };
        var segments = full.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segments)
            foreach (var (segment, name) in markers)
                if (seg.Equals(segment, StringComparison.OrdinalIgnoreCase)
                    || (segment == "OneDrive" && seg.StartsWith("OneDrive - ", StringComparison.OrdinalIgnoreCase))
                    || (segment == "Google Drive" && seg.StartsWith("GoogleDrive-", StringComparison.OrdinalIgnoreCase)))
                    return name;
        return null;
    }

    private static bool IsUnder(string full, string root)
    {
        try
        {
            var r = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            return full.StartsWith(r, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
    }
}
