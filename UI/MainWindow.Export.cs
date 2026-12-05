using System.IO;
using System.Windows;
using Microsoft.Win32;

namespace Phrasia;

/// <summary>Encrypted export of vault items to a portable .phrx file, and importing it back</summary>
public partial class MainWindow
{
    /// <summary>Unencrypted CSV exports the user chose to keep for now – Phrasia offers to delete them on close</summary>
    private readonly List<string> _plainExports = new();

    /// <summary>Unlocked vault: exports all / shown / selected items to an encrypted .phrx file (or, only for moving to another password manager, an unencrypted CSV)</summary>
    private async void ExportItems_Click(object sender, RoutedEventArgs e)
    {
        if (_vault is null || IsVaultBusy) return;
        if (_vault.Entries.Count == 0)
        {
            ShowEntryStatus("The vault is empty – there is nothing to export.", error: true);
            return;
        }

        var shown = EntriesList.Items.OfType<VaultEntry>().ToList();
        var selected = EntriesList.SelectedItem as VaultEntry;
        if (selected is not null && !_vault.Entries.Contains(selected)) selected = null; // a new, unsaved item
        var dlg = new ExportDialog(this, _vault.Entries.Count, shown.Count, selected?.Title);
        if (dlg.ShowDialog() != true) return;

        // snapshot the items now – the list can change while the file is being encrypted
        var items = (dlg.Scope switch
        {
            "selected" when selected is not null => new List<VaultEntry> { selected },
            "shown" => shown,
            _ => _vault.Entries.ToList(),
        }).Select(Clone).ToList();
        string master = dlg.MasterPassword, exportPassword = dlg.ExportPassword;
        if (dlg.IsCsv)
        {
            await ExportCsvAsync(items, master, dlg.CsvFormat);
            return;
        }

        var save = new SaveFileDialog
        {
            Title = "Save encrypted export",
            FileName = $"Phrasia-export-{DateTime.Now:yyyy-MM-dd}{VaultExport.FileExtension}",
            Filter = VaultExport.FileFilter,
            DefaultExt = VaultExport.FileExtension,
            AddExtension = true,
            OverwritePrompt = true,
        };
        if (save.ShowDialog(this) != true) return;
        string path = save.FileName;
        if (Path.GetFullPath(path).Equals(Path.GetFullPath(_vault.FilePath), StringComparison.OrdinalIgnoreCase))
        {
            ShowEntryStatus("Choose another file – the export must not replace your vault.", error: true);
            return;
        }
        if (!EntropyDialog.EnsureFresh(this, "the salt and nonce of the export file")) return;

        var vault = _vault;
        if (vault is null) return; // auto-locked meanwhile
        ShowEntryStatus("Verifying the master password and encrypting the export…");
        try
        {
            await RunVaultOperationAsync(() =>
            {
                if (!vault.VerifyPassword(master)) throw new WrongPasswordException();
                // tuned to this PC, never below the safe floor; a weak export password (only possible with the safety
                // limits off) gets the strongest settings this PC allows – more Argon2id work for every guess
                bool weak = MasterPasswordPolicy.RequiredSecondsPerGuess(exportPassword) > 0;
                var kdf = (weak ? Argon2Calibrator.CalibrateMaximum() : Argon2Calibrator.Calibrate()).Params;
                VaultExport.Write(path, items, exportPassword, kdf, AppVersion);
            });
            EntropyPool.MarkConsumed();
            Log.Info("Encrypted export created ({Count} items)", items.Count);
            ShowEntryStatus($"Exported {items.Count} item{(items.Count == 1 ? "" : "s")} to an encrypted .phrx file ✓ – keep the export password safe.");
        }
        catch (WrongPasswordException)
        {
            _throttle.RegisterFailure();
            if (_throttle.RemainingLockout > TimeSpan.Zero)
                LockVault("Wrong master password during an export – the vault was locked.");
            else
                ShowEntryStatus("Wrong master password – nothing was exported.", error: true);
        }
        catch (ObjectDisposedException)
        {
            ShowEntryStatus("The vault was locked before the export finished – nothing was exported.", error: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
        {
            Log.Warn("Export failed: {Error}", ex.Message);
            ShowEntryStatus("Could not export: " + ex.Message, error: true);
        }
        finally
        {
            foreach (var item in items) item.Password = ""; // drop the copies' secrets as soon as possible
        }
    }

    /// <summary>Unencrypted CSV export: master password, cloud-folder warning, then an offer to delete the file as soon as the user has imported it elsewhere</summary>
    private async Task ExportCsvAsync(List<VaultEntry> items, string master, CsvExportFormat format)
    {
        try
        {
            var save = new SaveFileDialog
            {
                Title = "Save UNENCRYPTED CSV export",
                FileName = $"Phrasia-UNENCRYPTED-{DateTime.Now:yyyy-MM-dd}.csv",
                Filter = VaultCsvExport.FileFilter,
                DefaultExt = ".csv",
                AddExtension = true,
                OverwritePrompt = true,
            };
            if (save.ShowDialog(this) != true) return;
            string path = save.FileName;
            if (_vault is null) return;
            if (Path.GetFullPath(path).Equals(Path.GetFullPath(_vault.FilePath), StringComparison.OrdinalIgnoreCase))
            {
                ShowEntryStatus("Choose another file – the export must not replace your vault.", error: true);
                return;
            }

            if (VaultCsvExport.CloudFolderOf(path) is { } cloud)
            {
                var answer = AppMessageBox.Show(this,
                    $"This folder looks like it is synced to {cloud}.\n\nThe unencrypted passwords would be uploaded to the cloud and " +
                    "could stay in its version history and recycle bin even after you delete the file.\n\n" +
                    "Save it here anyway? (Recommended: No – choose a local folder such as the Desktop of this PC.)",
                    "Cloud folder", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
                if (answer != MessageBoxResult.Yes) { ShowEntryStatus("Export cancelled – nothing was written."); return; }
            }

            var vault = _vault;
            if (vault is null) return;
            ShowEntryStatus("Verifying the master password and writing the CSV…");
            try
            {
                await RunVaultOperationAsync(() =>
                {
                    if (!vault.VerifyPassword(master)) throw new WrongPasswordException();
                    VaultCsvExport.Write(path, items, format);
                });
            }
            catch (WrongPasswordException)
            {
                _throttle.RegisterFailure();
                if (_throttle.RemainingLockout > TimeSpan.Zero)
                    LockVault("Wrong master password during an export – the vault was locked.");
                else
                    ShowEntryStatus("Wrong master password – nothing was exported.", error: true);
                return;
            }
            catch (ObjectDisposedException)
            {
                ShowEntryStatus("The vault was locked before the export finished – nothing was exported.", error: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                Log.Warn("CSV export failed: {Error}", ex.Message);
                ShowEntryStatus("Could not export: " + ex.Message, error: true);
                return;
            }

            Log.Warn("UNENCRYPTED CSV export created ({Count} items, {Format})", items.Count, format);
            ShowEntryStatus($"Unencrypted CSV with {items.Count} item{(items.Count == 1 ? "" : "s")} created – delete it after use!", error: true);

            var done = AppMessageBox.Show(this,
                $"The CSV file with {items.Count} unencrypted password{(items.Count == 1 ? "" : "s")} is ready:\n{path}\n\n" +
                "Import it into the other app now – you can switch to it while this message is open.\n\n" +
                "When you are done, click Yes and Phrasia will overwrite and delete the file.\n" +
                "No keeps it for now – Phrasia will remind you when it closes.",
                "Delete the CSV after importing", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.Yes);
            if (done == MessageBoxResult.Yes) DeletePlainExport(path);
            else
            {
                _plainExports.Add(path);
                ShowEntryStatus("The unencrypted CSV is still on disk – Phrasia will offer to delete it when it closes.", error: true);
            }
        }
        finally
        {
            foreach (var item in items) item.Password = "";
        }
    }

    /// <summary>Overwrites and deletes an unencrypted export; on failure tells the user to delete it manually</summary>
    private bool DeletePlainExport(string path)
    {
        try
        {
            if (File.Exists(path)) Vault.SecureDeleteFile(path);
            _plainExports.Remove(path);
            Log.Info("Unencrypted CSV export securely deleted");
            ShowEntryStatus("The CSV file was overwritten and deleted ✓");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn("Could not delete the CSV export: {Error}", ex.Message);
            AppMessageBox.Show(this,
                "The CSV file could not be deleted (is it open in another app?):\n" + path + "\n\n" + ex.Message +
                "\n\nClose the other app and delete it yourself – and empty the Recycle Bin.",
                "Delete CSV", MessageBoxButton.OK, MessageBoxImage.Warning);
            return false;
        }
    }

    /// <summary>On close: offers to delete unencrypted CSV exports that still exist</summary>
    private bool OfferPlainExportCleanup()
    {
        _plainExports.RemoveAll(p => !File.Exists(p));
        if (_plainExports.Count == 0) return true;
        var answer = AppMessageBox.Show(this,
            "These unencrypted CSV exports are still on disk:\n\n" + string.Join("\n", _plainExports) +
            "\n\nYes – overwrite and delete them now\nNo – keep them (delete them yourself!)\nCancel – go back to Phrasia",
            "Unencrypted exports", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Yes);
        if (answer == MessageBoxResult.Cancel) return false;
        if (answer == MessageBoxResult.Yes)
            foreach (var p in _plainExports.ToList()) DeletePlainExport(p);
        return true;
    }

    /// <summary>Imports items from a .phrx export (called from the import button when the file is one)</summary>
    private async Task ImportPhrasiaExportAsync(string path)
    {
        var prompt = new PasswordPrompt(this, "Enter the export password of this Phrasia export (.phrx):") { Title = "Open encrypted export" };
        if (prompt.ShowDialog() != true || prompt.Password.Length == 0) return;
        string pw = prompt.Password;

        ShowEntryStatus("Decrypting the export… (key derivation can take a few seconds)");
        VaultExportContent content;
        try
        {
            content = await RunVaultOperationAsync(() => VaultExport.Read(path, pw));
        }
        catch (WrongExportPasswordException ex)
        {
            // not the master password – it does not count toward the unlock throttle
            Log.Info("Export import: wrong export password or modified file");
            ShowEntryStatus(ex.Message + " Nothing was imported.", error: true);
            return;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or OutOfMemoryException)
        {
            Log.Warn("Export import failed: {Error}", ex.Message);
            AppMessageBox.Show(this, ex.Message, "Import failed", MessageBoxButton.OK, MessageBoxImage.Warning);
            ShowEntryStatus("Nothing was imported.", error: true);
            return;
        }

        if (_vault is null) return; // locked meanwhile
        int found = content.Entries.Count;
        int duplicates = KeePassImporter.RemoveExisting(_vault.Entries, content.Entries);
        int newer = content.Entries.Count(x => _vault.Entries.Any(v => v.Id == x.Id && x.Modified > v.Modified));
        int older = content.Entries.Count(x => _vault.Entries.Any(v => v.Id == x.Id && x.Modified <= v.Modified));
        int added = content.Entries.Count - newer - older;

        var summary = new List<string>
        {
            $"Exported {content.ExportedAt:g}" + (content.AppVersion.Length > 0 ? $" by Phrasia {content.AppVersion}" : ""),
            $"Items in the file: {found}",
        };
        if (duplicates > 0) summary.Add($"Already in your vault, unchanged: {duplicates}");
        if (newer > 0) summary.Add($"Newer version of an item you have (will be updated): {newer}");
        if (older > 0) summary.Add($"Older version of an item you have (kept as is): {older}");

        if (added + newer == 0)
        {
            AppMessageBox.Show(this, string.Join("\n", summary) + "\n\nThere is nothing new to import.",
                "Import", MessageBoxButton.OK, MessageBoxImage.Information);
            ShowEntryStatus("Nothing new to import.");
            return;
        }
        var answer = AppMessageBox.Show(this,
            string.Join("\n", summary) + $"\n\nAdd {added} new item{(added == 1 ? "" : "s")}" +
            (newer > 0 ? $" and update {newer}" : "") + "?",
            "Import", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.Yes);
        if (answer != MessageBoxResult.Yes || _vault is null)
        {
            ShowEntryStatus("Import cancelled – nothing was changed.");
            return;
        }

        var before = _vault.Entries.ToDictionary(x => x.Id, Clone);
        var (a, u, _) = _vault.Merge(content.Entries);
        if (!TrySaveVault())
        {
            // keep memory consistent with the file on disk: drop the added items, undo the updates
            _vault.Entries.RemoveAll(x => !before.ContainsKey(x.Id));
            foreach (var x in _vault.Entries) CopyFields(before[x.Id], x);
            RefreshList(_editing);
            return;
        }
        Log.Info("Imported from encrypted export: {Added} added, {Updated} updated", a, u);
        SetAttentionFilter(null);
        SearchBox.Text = "";
        RefreshList(_editing);
        ShowEntryStatus($"Imported {a} new and updated {u} item{(a + u == 1 ? "" : "s")} ✓");
    }

    /// <summary>Copies every stored field of <paramref name="from"/> onto <paramref name="to"/> (same Id)</summary>
    private static void CopyFields(VaultEntry from, VaultEntry to)
    {
        to.Title = from.Title;
        to.Username = from.Username;
        to.Password = from.Password;
        to.Url = from.Url;
        to.Note = from.Note;
        to.Created = from.Created;
        to.Modified = from.Modified;
        to.Critical = from.Critical;
        to.PasswordChanged = from.PasswordChanged;
    }

    /// <summary>A detached copy of an entry (the export must not hold references to live vault items)</summary>
    private static VaultEntry Clone(VaultEntry e) => new()
    {
        Id = e.Id,
        Title = e.Title,
        Username = e.Username,
        Password = e.Password,
        Url = e.Url,
        Note = e.Note,
        Created = e.Created,
        Modified = e.Modified,
        Critical = e.Critical,
        PasswordChanged = e.PasswordChanged,
    };
}
