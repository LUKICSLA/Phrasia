using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Phrasia;

/// <summary>Export: the format (encrypted .phrx, or – only for moving to another manager – unencrypted CSV with an explicit confirmation), which items, the current master password (to confirm it is really the owner) and, for .phrx, a new export password that protects the file on its own – it is not bound to this PC</summary>
internal sealed class ExportDialog : Window
{
    private readonly RadioButton _phrx = Radio("Encrypted Phrasia file (.phrx) – recommended", true, "ExportFormat");
    private readonly RadioButton _csv = Radio("Unencrypted CSV – only for moving to another password manager", false, "ExportFormat");
    private readonly ComboBox _csvFormat = new() { Width = 330, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(28, 8, 0, 0) };
    private readonly CheckBox _understand = new()
    {
        Content = new TextBlock
        {
            Text = "I understand the file will NOT be encrypted and I will delete it right after importing it elsewhere.",
            TextWrapping = TextWrapping.Wrap,
        },
        Margin = new Thickness(0, 10, 0, 0),
    };
    private readonly StackPanel _csvPanel = new() { Visibility = Visibility.Collapsed };
    private readonly StackPanel _passwordPanel = new();
    private readonly RadioButton _all;
    private readonly RadioButton _shown;
    private readonly RadioButton _selected;
    private readonly PasswordBox _master = new() { Margin = new Thickness(0, 6, 0, 0) };
    private readonly PasswordBox _password = new() { Margin = new Thickness(0, 6, 0, 0) };
    private readonly PasswordBox _confirm = new() { Margin = new Thickness(0, 6, 0, 0) };
    private readonly TextBlock _strength = new() { FontSize = 12, Margin = new Thickness(0, 4, 0, 0), TextWrapping = TextWrapping.Wrap };
    private readonly TextBox _suggestion = new() { IsReadOnly = true, FontFamily = new FontFamily("Consolas"), Margin = new Thickness(0, 6, 0, 0), Visibility = Visibility.Collapsed };
    private readonly TextBlock _error = new() { TextWrapping = TextWrapping.Wrap, FontSize = 12, Margin = new Thickness(0, 10, 0, 0) };

    public string MasterPassword => _master.Password;
    public string ExportPassword => _password.Password;

    /// <summary>True = unencrypted CSV; false = encrypted .phrx</summary>
    public bool IsCsv => _csv.IsChecked == true;
    public CsvExportFormat CsvFormat => (_csvFormat.SelectedItem as ComboBoxItem)?.Tag is CsvExportFormat f ? f : CsvExportFormat.Generic;

    /// <summary>"all", "shown" or "selected"</summary>
    public string Scope => _selected.IsChecked == true ? "selected" : _shown.IsChecked == true ? "shown" : "all";

    public ExportDialog(MainWindow owner, int allCount, int shownCount, string? selectedTitle)
    {
        Owner = owner;
        Title = "Export items";
        SizeToContent = SizeToContent.Height;
        Width = 540;
        MaxHeight = SystemParameters.WorkArea.Height - 40;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        FontFamily = owner.FontFamily;
        FontSize = 13;
        Background = R("WindowBrush");
        Foreground = R("TextBrush");
        _error.Foreground = R("DangerBrush");

        _all = Radio($"All items ({allCount})", true, "ExportScope");
        _shown = Radio($"Only the items shown in the list now ({shownCount}) – after search or filter", false, "ExportScope");
        _selected = Radio(selectedTitle is null ? "Only the selected item" : $"Only the selected item: {selectedTitle}", false, "ExportScope");
        foreach (var (label, f) in new[]
                 {
                     ("Generic – title, username, password, url, notes", CsvExportFormat.Generic),
                     ("Bitwarden", CsvExportFormat.Bitwarden),
                     ("Chrome / Edge / Firefox", CsvExportFormat.Browser),
                 })
            _csvFormat.Items.Add(new ComboBoxItem { Content = label, Tag = f });
        _csvFormat.SelectedIndex = 0;
        _shown.IsEnabled = shownCount > 0 && shownCount != allCount;
        _selected.IsEnabled = selectedTitle is not null;

        var root = new StackPanel { Margin = new Thickness(22, 18, 22, 18) };
        root.Children.Add(Section("FORMAT", first: true));
        root.Children.Add(_phrx);
        root.Children.Add(new TextBlock
        {
            TextWrapping = TextWrapping.Wrap,
            Style = (Style)Application.Current.Resources["HintText"],
            FontSize = 12,
            Margin = new Thickness(28, 2, 0, 0),
            Text = "Items encrypted by a separate export password (Argon2id + ChaCha20-Poly1305). Not bound to this PC: it opens in " +
                   "Phrasia on any computer – to move items, share selected logins, or keep an offline backup.",
        });
        root.Children.Add(_csv);
        _csvPanel.Children.Add(_csvFormat);
        _csvPanel.Children.Add(new Border
        {
            Background = R("DangerSoftBrush"),
            BorderBrush = R("DangerLineBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 8, 12, 8),
            Margin = new Thickness(0, 10, 0, 0),
            Child = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Foreground = R("DangerBrush"),
                FontSize = 12,
                Text = "Every password will be readable as plain text by anyone and any program that can open the file. " +
                       "Cloud folders (OneDrive, Dropbox, Google Drive…), backups and the Recycle Bin can keep copies. " +
                       "Do not open it in Excel – just import it into the other app, then let Phrasia overwrite and delete it.",
            },
        });
        _csvPanel.Children.Add(_understand);
        root.Children.Add(_csvPanel);

        root.Children.Add(Section("WHAT TO EXPORT"));
        root.Children.Add(_all);
        root.Children.Add(_shown);
        root.Children.Add(_selected);

        root.Children.Add(Section("CONFIRM IT'S YOU"));
        root.Children.Add(Label("Current master password"));
        root.Children.Add(_master);

        _passwordPanel.Children.Add(Section("EXPORT PASSWORD"));
        _passwordPanel.Children.Add(new TextBlock
        {
            Text = "Choose a new password for the file. Anyone who has the file and this password can read the exported items – " +
                   "do not reuse your master password if you give the file to someone else.",
            Style = (Style)Application.Current.Resources["HintText"],
            FontSize = 12,
        });
        _passwordPanel.Children.Add(Label("Export password"));
        _passwordPanel.Children.Add(_password);
        _passwordPanel.Children.Add(_strength);
        _passwordPanel.Children.Add(Label("Repeat the export password"));
        _passwordPanel.Children.Add(_confirm);
        var suggest = new Button
        {
            Content = "Suggest a strong password",
            Style = (Style)Application.Current.Resources["GhostButton"],
            HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 8, 0, 0),
        };
        suggest.Click += (_, _) => Suggest();
        _passwordPanel.Children.Add(suggest);
        _passwordPanel.Children.Add(_suggestion);
        root.Children.Add(_passwordPanel);
        root.Children.Add(_error);

        var ok = new Button { Content = "Export…", IsDefault = true, MinWidth = 100, Margin = new Thickness(0, 16, 8, 0), Style = (Style)Application.Current.Resources["PrimaryButton"] };
        ok.Click += (_, _) => Accept();
        var cancel = new Button { Content = "Cancel", IsCancel = true, MinWidth = 90, Margin = new Thickness(0, 16, 0, 0), Style = (Style)Application.Current.Resources["GhostButton"] };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(ok);
        buttons.Children.Add(cancel);
        root.Children.Add(buttons);
        Content = new ScrollViewer { Content = root, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        _password.PasswordChanged += (_, _) => UpdateStrength();
        PreviewKeyDown += (_, e) =>
        {
            if (e.Key != System.Windows.Input.Key.F1) return;
            owner.ShowHelp("import-export#phrasia-export");
            e.Handled = true;
        };
        _phrx.Checked += (_, _) => UpdateFormat();
        _csv.Checked += (_, _) => UpdateFormat();
        SourceInitialized += (_, _) => { if (owner.IsCaptureProtectionOn) MainWindow.ApplyCaptureProtection(this, true); };
        Loaded += (_, _) => _master.Focus();
        Closed += (_, _) => _suggestion.Clear();
    }

    /// <summary>Shows the export-password fields for .phrx, the CSV layout and warning for CSV</summary>
    private void UpdateFormat()
    {
        _csvPanel.Visibility = IsCsv ? Visibility.Visible : Visibility.Collapsed;
        _passwordPanel.Visibility = IsCsv ? Visibility.Collapsed : Visibility.Visible;
        _error.Text = "";
    }

    private void UpdateStrength()
    {
        string pw = _password.Password;
        if (pw.Length == 0) { _strength.Text = ""; return; }
        var (text, level) = MasterPasswordPolicy.Describe(pw);
        var lines = new List<string> { text };
        bool weak = MasterPasswordPolicy.RequiredSecondsPerGuess(pw) > 0;
        if (weak && MasterPasswordPolicy.AllowWeak)
            lines.Add("Because it is weak, the file will be protected with the strongest Argon2id settings this PC allows " +
                      "(more work per guess – the export and opening the file take longer).");
        // cost per guess: the calibrated Argon2id of this PC (no PIM in an export); before it is measured, the target
        // unlock time is a lower bound – the weak-password case uses even stronger settings, so it is a lower bound
        // too
        var cal = Argon2Calibrator.TryGetCached();
        double perGuess = cal is not null ? cal.EstimatedMs / 1000.0 : Argon2Calibrator.TargetMs / 1000.0;
        lines.Add(OfflineCrackEstimate.Describe(MasterPasswordPolicy.EstimateBits(pw), perGuess, "the .phrx file",
            atLeast: cal is null || weak));
        _strength.Text = string.Join("\n", lines);
        _strength.Foreground = R(level switch { 0 => "SuccessBrush", 1 => "WarningBrush", _ => "DangerBrush" });
    }

    private void Suggest()
    {
        if (Owner is Window w && !EntropyDialog.EnsureFresh(w, "the export password")) return;
        string pw = MasterPasswordPolicy.Suggest();
        _password.Password = pw;
        _confirm.Password = pw;
        _suggestion.Text = pw;
        _suggestion.Visibility = Visibility.Visible;
        _error.Text = "Write this password down or store it safely – without it the export cannot be opened.";
        _error.Foreground = R("WarningBrush");
    }

    private void Accept()
    {
        _error.Foreground = R("DangerBrush");
        if (_master.Password.Length == 0) { _error.Text = "Enter your current master password."; _master.Focus(); return; }
        if (IsCsv)
        {
            if (_understand.IsChecked != true)
            {
                _error.Text = "Confirm that you understand the CSV file is not encrypted.";
                return;
            }
            DialogResult = true;
            return;
        }
        var problem = MasterPasswordPolicy.Validate(_password.Password);
        if (problem is not null) { _error.Text = "Export password: " + problem; _password.Focus(); return; }
        if (_password.Password != _confirm.Password) { _error.Text = "The export passwords do not match."; _confirm.Focus(); return; }
        if (_password.Password == _master.Password)
        {
            var answer = AppMessageBox.Show(this,
                "The export password is the same as your master password.\n\nIf you ever give the file to someone, they would " +
                "learn your master password. Use it anyway?", "Export password",
                MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes) return;
        }
        DialogResult = true;
    }

    private static Brush R(string key) =>
        Application.Current.Resources[key] as Brush ?? Brushes.Gray;

    private static RadioButton Radio(string text, bool isChecked, string group) => new()
    {
        Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap },
        IsChecked = isChecked,
        GroupName = group,
        Margin = new Thickness(0, 6, 0, 0),
    };

    private static TextBlock Section(string text, bool first = false) => new()
    {
        Text = text,
        Style = (Style)Application.Current.Resources["SectionLabel"],
        Margin = new Thickness(0, first ? 0 : 18, 0, 2),
    };

    private static TextBlock Label(string text) => new()
    {
        Text = text,
        FontWeight = FontWeights.SemiBold,
        Margin = new Thickness(0, 10, 0, 0),
    };
}
