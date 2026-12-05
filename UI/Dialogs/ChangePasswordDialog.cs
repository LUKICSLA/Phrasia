using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace Phrasia;

/// <summary>Changes the master password, the PIM, or both in one re-encryption</summary>
internal sealed class ChangePasswordDialog : Window
{
    private readonly PasswordBox _current = NewBox();
    private readonly PasswordBox _new = NewBox();
    private readonly PasswordBox _confirm = NewBox();
    private readonly PasswordBox _newPim = new() { MaxLength = 3, Width = 110, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 4, 0, 0) };
    private readonly PasswordBox _confirmPim = new() { MaxLength = 3, Width = 110, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 4, 0, 0) };
    private readonly TextBlock _info = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 10, 0, 0) };
    private readonly Button _ok;
    private readonly TextBox _suggestion = new() { IsReadOnly = true, FontSize = 15, Margin = new Thickness(0, 4, 0, 0) };
    private readonly StackPanel _suggestionPanel = new() { Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
    private readonly bool _usesPim;
    private readonly Func<string, int?, (string? Problem, string? Info)>? _assess;

    /// <summary>The current master password entered by the user</summary>
    public string CurrentPassword => _current.Password;

    /// <summary>The new master password, or null to keep the current one</summary>
    public string? NewPassword => _new.Password.Length == 0 ? null : _new.Password;

    /// <summary>The new PIM, or null to keep the current one</summary>
    public int? NewPim => _usesPim && int.TryParse(_newPim.Password.Trim(), out var p) ? p : null;

    /// <param name="usesPim">False for old PIM-less vaults – the PIM section is hidden</param>
    /// <param name="assess">Extra check of the resulting combination (effective password, new PIM or null = unchanged): a blocking problem (e.g. a weak password without enough work per guess) and/or an information line (the offline crack-time estimate)</param>
    public ChangePasswordDialog(Window owner, bool usesPim, Func<string, int?, (string? Problem, string? Info)>? assess = null)
    {
        _usesPim = usesPim;
        _assess = assess;
        Owner = owner;
        Title = usesPim ? "Change master password / PIM" : "Change master password";
        SizeToContent = SizeToContent.WidthAndHeight;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        FontFamily = owner.FontFamily;
        FontSize = 13;
        Background = (Brush)Application.Current.Resources["WindowBrush"];

        _ok = new Button
        {
            Content = "Change", IsDefault = true, IsEnabled = false, MinWidth = 100, Margin = new Thickness(0, 16, 8, 0),
            Style = (Style)Application.Current.Resources["PrimaryButton"]
        };
        _ok.Click += (_, _) => DialogResult = true;
        var cancel = new Button
        {
            Content = "Cancel", IsCancel = true, Margin = new Thickness(0, 16, 0, 0),
            Style = (Style)Application.Current.Resources["GhostButton"]
        };

        var suggest = new Button
        {
            Content = "Suggest a strong password", HorizontalAlignment = HorizontalAlignment.Left,
            Margin = new Thickness(0, 8, 0, 0), Style = (Style)Application.Current.Resources["SecondaryButton"]
        };
        suggest.Click += (_, _) =>
        {
            if (!EntropyDialog.EnsureFresh(this, "your new master password")) return;
            string pw = MasterPasswordPolicy.Suggest();
            _suggestion.Text = pw;
            _suggestionPanel.Visibility = Visibility.Visible;
            _new.Password = pw;
            _confirm.Password = pw;
        };
        if (Application.Current.TryFindResource("MonoFont") is FontFamily mono) _suggestion.FontFamily = mono;
        _suggestionPanel.Children.Add(new TextBlock
        {
            Text = "Memorize it (or write it on paper and keep it somewhere safe):",
            TextWrapping = TextWrapping.Wrap, FontSize = 12,
            Foreground = (Brush)Application.Current.Resources["MutedBrush"]
        });
        _suggestionPanel.Children.Add(_suggestion);

        _new.PasswordChanged += (_, _) =>
        {
            // a suggestion that is no longer the new password must not stay on screen
            if (_suggestionPanel.Visibility == Visibility.Visible && _new.Password != _suggestion.Text)
            {
                _suggestion.Text = "";
                _suggestionPanel.Visibility = Visibility.Collapsed;
            }
            Validate();
        };
        foreach (var box in new[] { _confirm, _current, _newPim, _confirmPim }) box.PasswordChanged += (_, _) => Validate();

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
        buttons.Children.Add(_ok);
        buttons.Children.Add(cancel);

        var root = new StackPanel { Margin = new Thickness(22), Width = 420 };
        root.Children.Add(new TextBlock
        {
            Text = "The vault will be re-encrypted with a new key and a fresh salt. Existing header backups, vault backups " +
                   "and exported device keys keep the OLD password and PIM – create new ones afterwards.",
            TextWrapping = TextWrapping.Wrap,
            Foreground = (Brush)Application.Current.Resources["MutedBrush"]
        });
        root.Children.Add(Label("Current master password"));
        root.Children.Add(_current);

        root.Children.Add(Section("NEW MASTER PASSWORD"));
        root.Children.Add(Hint("Leave both fields empty to keep the current password."));
        root.Children.Add(Label("New master password"));
        root.Children.Add(_new);
        root.Children.Add(suggest);
        root.Children.Add(_suggestionPanel);
        root.Children.Add(Label("Confirm new master password"));
        root.Children.Add(_confirm);

        if (usesPim)
        {
            root.Children.Add(Section("NEW PIM"));
            root.Children.Add(Hint($"A number {Vault.MinPim}–{Vault.MaxPim}. Higher = more Argon2id work for every guess and a " +
                                   "proportionally slower unlock. Leave both fields empty to keep the current PIM. " +
                                   "If you forget the PIM, the vault cannot be opened."));
            var pimRow = new StackPanel { Orientation = Orientation.Horizontal };
            var left = new StackPanel { Margin = new Thickness(0, 0, 16, 0) };
            left.Children.Add(Label("New PIM"));
            left.Children.Add(_newPim);
            var right = new StackPanel();
            right.Children.Add(Label("Repeat new PIM"));
            right.Children.Add(_confirmPim);
            pimRow.Children.Add(left);
            pimRow.Children.Add(right);
            root.Children.Add(pimRow);
        }

        root.Children.Add(_info);
        root.Children.Add(buttons);
        Content = root;

        Loaded += (_, _) => _current.Focus();
        // the dialog can show a password in plain text – follow the main window's screen-capture protection
        SourceInitialized += (_, _) =>
        {
            if (owner is MainWindow main && main.IsCaptureProtectionOn) MainWindow.ApplyCaptureProtection(this, true);
        };
        Closed += (_, _) => _suggestion.Text = "";
    }

    /// <summary>Checks the fields and the resulting combination; updates the hint and the Change button</summary>
    private void Validate()
    {
        string pw = _new.Password, pimText = _newPim.Password.Trim();
        bool changePassword = pw.Length > 0 || _confirm.Password.Length > 0;
        bool changePim = _usesPim && (pimText.Length > 0 || _confirmPim.Password.Length > 0);

        string? problem = null;
        if (_current.Password.Length == 0) problem = "Enter your current master password.";
        else if (!changePassword && !changePim) problem = _usesPim ? "Enter a new master password, a new PIM, or both." : "";
        else if (changePassword && MasterPasswordPolicy.Validate(pw) is { } policy) problem = policy;
        else if (changePassword && pw == _current.Password) problem = "The new password must be different from the current one.";
        else if (changePassword && _confirm.Password != pw) problem = "The new passwords do not match.";
        else if (changePim && (!int.TryParse(pimText, out int pim) || pim < Vault.MinPim || pim > Vault.MaxPim))
            problem = $"The PIM must be a number between {Vault.MinPim} and {Vault.MaxPim}.";
        else if (changePim && _confirmPim.Password.Trim() != pimText) problem = "The new PIMs do not match.";

        // the resulting combination: new (or current) password * new (or current) PIM
        string? extra = null;
        if (problem is null && _assess is not null)
        {
            var (block, info) = _assess(changePassword ? pw : _current.Password, changePim ? NewPim : null);
            extra = info;
            problem = block;
        }

        _ok.IsEnabled = problem is null;
        if (problem is null)
        {
            string head = "";
            int level = 0;
            if (changePassword) (head, level) = MasterPasswordPolicy.Describe(pw);
            _info.Text = string.Join("\n", new[] { changePassword ? "New password: " + head : null, extra }.Where(x => !string.IsNullOrEmpty(x)));
            _info.Foreground = level == 0 ? Brushes.ForestGreen : (Brush)Application.Current.Resources["WarningBrush"];
        }
        else
        {
            _info.Text = problem + (extra is null || problem.Length == 0 ? "" : "\n" + extra);
            _info.Foreground = Brushes.Firebrick;
        }
    }

    /// <summary>Creates an empty password box</summary>
    private static PasswordBox NewBox() => new();

    /// <summary>Creates a field label</summary>
    private static TextBlock Label(string text) => new()
    {
        Text = text,
        FontWeight = FontWeights.SemiBold,
        Margin = new Thickness(0, 10, 0, 0)
    };

    private static TextBlock Section(string text) => new()
    {
        Text = text,
        Style = (Style)Application.Current.Resources["SectionLabel"],
        Margin = new Thickness(0, 18, 0, 0),
    };

    private static TextBlock Hint(string text) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        FontSize = 12,
        Margin = new Thickness(0, 2, 0, 0),
        Foreground = (Brush)Application.Current.Resources["MutedBrush"],
    };
}
