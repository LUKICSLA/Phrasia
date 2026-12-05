using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace Phrasia;

/// <summary>Wizard for Settings -> Advanced -> "Remove Phrasia's safety limits": read the risks (Next unlocks after a countdown); tick every statement and answer three check questions correctly (answers in random order; a wrong answer locks the quiz for a while and resets it); enter the master password and PIM when a vault exists (it must be unlocked; wrong attempts count toward the waits); type a random code (no pasting)</summary>
internal sealed class LimitsConsentDialog : Window
{
    private const int ReadSeconds = 30;
    private const int QuizPenaltySeconds = 30;
    private const string CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O, 1/I

    private readonly MainWindow _main;
    private readonly bool _extend;
    private readonly ComboBox _duration = new() { Width = 200, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 6, 0, 0) };

    /// <summary>How long the limits stay off (minutes) – chosen in the last step</summary>
    public int SelectedMinutes => (_duration.SelectedItem as ComboBoxItem)?.Tag is int m ? m : AppSettings.DefaultOverrideMinutes;
    private readonly bool _askPassword;
    private readonly bool _askPim;
    private readonly List<(string Title, FrameworkElement Body, Func<bool> CanContinue)> _steps = new();
    private int _step;

    private readonly TextBlock _header = new() { FontSize = 17, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _progress = new() { FontSize = 12, Margin = new Thickness(0, 2, 0, 0) };
    private readonly ContentControl _body = new();
    private readonly Button _back = new() { Content = "Back", MinWidth = 90, Margin = new Thickness(0, 0, 8, 0) };
    private readonly Button _next = new() { MinWidth = 150, Margin = new Thickness(0, 0, 8, 0) };
    private readonly Button _cancel = new() { Content = "Keep the limits", IsCancel = true, MinWidth = 120 };

    // reading
    private readonly DispatcherTimer _countdown = new() { Interval = TimeSpan.FromSeconds(1) };
    private int _secondsLeft = ReadSeconds;
    // understanding
    private readonly List<CheckBox> _statements = new();
    private readonly List<(List<RadioButton> Options, RadioButton Correct)> _questions = new();
    private readonly TextBlock _quizFeedback = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
    private readonly DispatcherTimer _quizPenalty = new() { Interval = TimeSpan.FromSeconds(1) };
    private int _penaltyLeft;
    private bool _resettingQuiz;
    // ownership
    private readonly PasswordBox _password = new() { Margin = new Thickness(0, 6, 0, 0) };
    private readonly PasswordBox _pim = new() { MaxLength = 3, Width = 110, HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 6, 0, 0) };
    private readonly TextBlock _passwordError = new() { FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 8, 0, 0) };
    private bool _ownershipVerified;
    private bool _checking;
    // code
    private readonly string _code = RandomCode(6);
    private readonly TextBox _phrase = new() { Margin = new Thickness(0, 6, 0, 0) };

    /// <summary>The exact phrase the user has to type, e.g. "I ACCEPT THE RISK K7QM2X"</summary>
    private string ConfirmPhrase => $"I ACCEPT THE RISK {_code}";

    /// <param name="extend">True = keep an active removal going longer (ownership, a new code and a new duration only)</param>
    public LimitsConsentDialog(Window owner, MainWindow main, bool extend = false)
    {
        _main = main;
        _extend = extend;
        foreach (var m in AppSettings.OverrideDurationChoices)
            _duration.Items.Add(new ComboBoxItem { Content = AppSettings.DurationText(m) + (m == AppSettings.DefaultOverrideMinutes ? " (default)" : ""), Tag = m });
        _duration.SelectedItem = _duration.Items.Cast<ComboBoxItem>().First(i => (int)i.Tag == AppSettings.DefaultOverrideMinutes);
        _askPassword = main.VaultStateForConsent == ConsentVaultState.Unlocked;
        _askPim = _askPassword && main.VaultUsesPimForConsent;
        Owner = owner;
        Title = extend ? "Keep the safety limits off longer" : "Remove the safety limits";
        Width = 600;
        SizeToContent = SizeToContent.Height;
        MaxHeight = SystemParameters.WorkArea.Height - 40;
        ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ShowInTaskbar = false;
        FontFamily = owner.FontFamily;
        FontSize = 13;
        SetResourceReference(BackgroundProperty, "WindowBrush");
        SetResourceReference(ForegroundProperty, "TextBrush");
        _progress.SetResourceReference(TextBlock.ForegroundProperty, "MutedBrush");
        _quizFeedback.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
        _passwordError.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
        _back.Style = _cancel.Style = (Style)Application.Current.Resources["GhostButton"];
        _next.Style = (Style)Application.Current.Resources["PrimaryButton"];

        if (extend)
        {
            _secondsLeft = 0;
            _steps.Add(("Keep the limits off longer?", ExtendIntroStep(), () => true));
        }
        else
        {
            _steps.Add(("Read this first", ReadStep(), () => _secondsLeft <= 0));
            _steps.Add(("Confirm that you understand", UnderstandStep(), QuizPassed));
        }
        if (_askPassword) _steps.Add(("Prove it is you", OwnershipStep(), () => _password.Password.Length > 0 && (!_askPim || _pim.Password.Length > 0)));
        _steps.Add(("Final confirmation", CodeStep(), () => NormalizePhrase(_phrase.Text) == ConfirmPhrase));

        _back.Click += (_, _) => ShowStep(_step - 1);
        _next.Click += async (_, _) => await NextAsync();

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 18, 0, 0) };
        buttons.Children.Add(_back);
        buttons.Children.Add(_next);
        buttons.Children.Add(_cancel);

        var separator = new Border { Height = 1, Margin = new Thickness(0, 12, 0, 12) };
        separator.SetResourceReference(Border.BackgroundProperty, "LineBrush");
        var root = new StackPanel { Margin = new Thickness(24, 20, 24, 20) };
        root.Children.Add(_header);
        root.Children.Add(_progress);
        root.Children.Add(separator);
        root.Children.Add(_body);
        root.Children.Add(buttons);
        Content = new ScrollViewer { Content = root, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };

        _countdown.Tick += (_, _) =>
        {
            if (--_secondsLeft <= 0) _countdown.Stop();
            UpdateButtons();
        };
        _quizPenalty.Tick += (_, _) => QuizPenaltyTick();
        Closed += (_, _) => { _countdown.Stop(); _quizPenalty.Stop(); _password.Clear(); _pim.Clear(); };
        ShowStep(0);
        if (_secondsLeft > 0) _countdown.Start();
    }

    // Steps

    private FrameworkElement ReadStep()
    {
        var p = new StackPanel();
        p.Children.Add(Para("Phrasia's limits exist because a weak master password is the easiest way into a password vault. " +
                            "With the limits off, Phrasia still shows how strong a password is, but no longer stops you."));
        p.Children.Add(Heading("Removing the limits allows"));
        p.Children.Add(Bullet("a master password and an export password (.phrx) of any length and strength,"));
        p.Children.Add(Bullet("“Never” for the auto-lock and for clearing copied passwords."));
        p.Children.Add(Heading("How it works"));
        p.Children.Add(Bullet($"After you finish and click Save, a red banner in the main window counts down {AppSettings.OverrideCountdownMinutes} minutes. " +
                              "Until it reaches zero you can cancel with one click – nothing changes before that."));
        p.Children.Add(Bullet($"A weak password must cost more Argon2id work per guess – at least {MasterPasswordPolicy.WeakSecondsPerGuess:0} s, " +
                              $"or {MasterPasswordPolicy.VeryWeakSecondsPerGuess:0} s below {MasterPasswordPolicy.VeryWeakBelowBits:0} bits – so you will need a higher PIM and unlocking will be slower."));
        p.Children.Add(Bullet($"The removal is always temporary – {AppSettings.DurationText(AppSettings.OverrideDurationChoices[0])} to " +
                              $"{AppSettings.DurationText(AppSettings.MaxOverrideMinutes)}. Then the limits come back on by themselves; keeping them off " +
                              "longer needs your master password, PIM and a new code again."));
        p.Children.Add(Heading("This never changes"));
        p.Children.Add(Bullet("the waits after wrong passwords, the encryption, the PIM, the device binding, and locking when Windows locks or sleeps."));
        p.Children.Add(Warning("Even with extra work per guess, a single ordinary word can be guessed in minutes by a well-funded attacker who has " +
                               "the vault file and this PC's device secret – for example through malware on this PC. You take full responsibility for that."));
        return p;
    }

    private FrameworkElement UnderstandStep()
    {
        var p = new StackPanel();
        p.Children.Add(Para("Tick each statement only if it is true for you."));
        foreach (var text in new[]
                 {
                     "I understand that nobody – not even the author of Phrasia – can recover my vault if I forget the password or PIM, or protect it once a weak password is guessed.",
                     "I understand that with a weak password my vault is only as safe as this computer is free of malware.",
                     "I understand that a weak password needs more work per guess, so I will need a higher PIM and unlocking will take longer.",
                     "I understand that “Never” for the auto-lock or clipboard leaves my vault and copied passwords open whenever I walk away.",
                 })
        {
            var cb = new CheckBox { Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap }, Margin = new Thickness(0, 8, 0, 0) };
            cb.Checked += (_, _) => UpdateButtons();
            cb.Unchecked += (_, _) => UpdateButtons();
            _statements.Add(cb);
            p.Children.Add(cb);
        }

        p.Children.Add(Heading("Check questions – all three must be right"));
        p.Children.Add(Para($"A wrong answer locks the questions for {QuizPenaltySeconds} seconds and starts them again."));
        AddQuestion(p, 1,
            "Someone copies your vault and this PC's device secret (for example malware). Your master password is one ordinary word " +
            "and each guess costs 15 s on this PC. Roughly how long could a well-funded attacker (~100,000× this PC) need?",
            ("Minutes to hours", true), ("A few years", false), ("Thousands of years", false), ("It cannot be done – the vault is encrypted", false));
        AddQuestion(p, 2,
            "You forget your master password. Who can open your vault for you?",
            ("Nobody", true), ("The author of Phrasia", false), ("Microsoft, through my Windows account", false), ("A password-reset e-mail", false));
        AddQuestion(p, 3,
            "The auto-lock is set to “Never” and you walk away from your unlocked PC. What happens to the vault?",
            ("It stays open until I lock it, minimize the window (if set) or Windows locks", true),
            ("It locks after 5 minutes anyway", false),
            ("Phrasia asks for the master password again", false),
            ("Windows encrypts it automatically", false));
        p.Children.Add(_quizFeedback);
        return p;
    }

    private void AddQuestion(StackPanel p, int number, string question, params (string Text, bool Correct)[] options)
    {
        p.Children.Add(new TextBlock { Text = $"{number}. {question}", TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 12, 0, 2) });
        var radios = new List<RadioButton>();
        RadioButton? correct = null;
        foreach (var (text, isCorrect) in options.OrderBy(_ => RandomNumberGenerator.GetInt32(1000)))
        {
            var rb = new RadioButton
            {
                Content = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap },
                GroupName = "LimitsQuiz" + number,
                Margin = new Thickness(8, 4, 0, 0),
            };
            if (isCorrect) correct = rb;
            rb.Checked += (_, _) => AnswerChosen(rb);
            radios.Add(rb);
            p.Children.Add(rb);
        }
        _questions.Add((radios, correct!));
    }

    private void AnswerChosen(RadioButton chosen)
    {
        if (_resettingQuiz) return;
        if (_questions.Any(q => q.Options.Contains(chosen) && q.Correct != chosen))
        {
            _penaltyLeft = QuizPenaltySeconds;
            foreach (var (options, _) in _questions) foreach (var rb in options) rb.IsEnabled = false;
            _quizFeedback.Text = $"That answer is not right. Read the questions again – they unlock in {_penaltyLeft} s and start over.";
            _quizPenalty.Start();
        }
        else _quizFeedback.Text = "";
        UpdateButtons();
    }

    private void QuizPenaltyTick()
    {
        if (--_penaltyLeft > 0)
        {
            _quizFeedback.Text = $"That answer is not right. Read the questions again – they unlock in {_penaltyLeft} s and start over.";
            return;
        }
        _quizPenalty.Stop();
        _resettingQuiz = true;
        foreach (var (options, _) in _questions)
            foreach (var rb in options) { rb.IsChecked = false; rb.IsEnabled = true; }
        _resettingQuiz = false;
        _quizFeedback.Text = "";
        UpdateButtons();
    }

    private bool QuizPassed() =>
        _penaltyLeft <= 0 && _statements.All(c => c.IsChecked == true) && _questions.All(q => q.Correct.IsChecked == true);

    private FrameworkElement ExtendIntroStep()
    {
        var p = new StackPanel();
        p.Children.Add(Para("The safety limits are off for a limited time only. If you still need them off, confirm it again – " +
                            "with your master password, PIM and a new code."));
        p.Children.Add(Bullet("Weak master and export passwords stay allowed (with more Argon2id work per guess)."));
        p.Children.Add(Bullet("“Never” stays available for the auto-lock and clipboard clearing."));
        p.Children.Add(Warning("If you no longer need it, close this window and click “Turn the limits back on” instead."));
        return p;
    }

    private FrameworkElement OwnershipStep()
    {
        var p = new StackPanel();
        p.Children.Add(Para("Only the owner of the vault may remove its limits. A wrong password or PIM counts toward the waits after wrong attempts."));
        p.Children.Add(Heading("Master password"));
        p.Children.Add(_password);
        if (_askPim)
        {
            p.Children.Add(Heading("PIM"));
            p.Children.Add(_pim);
        }
        p.Children.Add(_passwordError);
        _password.PasswordChanged += (_, _) => { _ownershipVerified = false; _passwordError.Text = ""; UpdateButtons(); };
        _pim.PasswordChanged += (_, _) => { _ownershipVerified = false; _passwordError.Text = ""; UpdateButtons(); };
        return p;
    }

    private FrameworkElement CodeStep()
    {
        var p = new StackPanel();
        p.Children.Add(Para(_extend
            ? "The new time starts now – it is not added to the time that is left."
            : $"Nothing changes yet. When you click Save in Settings, the main window shows a {AppSettings.OverrideCountdownMinutes}-minute " +
              "countdown with a Cancel button; the limits are removed only when it runs out. If you close Phrasia during the " +
              "countdown, it starts again at the next start."));
        p.Children.Add(Heading(_extend ? "Keep the limits off for" : "Turn the limits off for"));
        p.Children.Add(_duration);
        p.Children.Add(new TextBlock
        {
            Text = "Choose the shortest time you need. Afterwards the limits come back on by themselves.",
            FontSize = 12, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 0),
        }.Muted());
        p.Children.Add(Heading("Type this exactly (pasting is disabled)"));
        var code = new TextBlock
        {
            Text = ConfirmPhrase,
            FontFamily = new System.Windows.Media.FontFamily("Cascadia Mono, Consolas"),
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Margin = new Thickness(0, 4, 0, 4),
        };
        code.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
        p.Children.Add(code);
        p.Children.Add(_phrase);
        _phrase.TextChanged += (_, _) => UpdateButtons();
        DataObject.AddPastingHandler(_phrase, (_, e) => e.CancelCommand());
        _phrase.ContextMenu = null;
        _phrase.CommandBindings.Add(new CommandBinding(ApplicationCommands.Paste, (_, _) => { }, (_, e) => { e.CanExecute = false; e.Handled = true; }));
        return p;
    }

    // Navigation

    private bool IsLast => _step == _steps.Count - 1;
    private bool IsOwnershipStep => _askPassword && _steps[_step].Title == "Prove it is you";

    private void ShowStep(int step)
    {
        _step = Math.Clamp(step, 0, _steps.Count - 1);
        _header.Text = _steps[_step].Title;
        _progress.Text = $"{(_extend ? "Extend – " : "")}Step {_step + 1} of {_steps.Count}";
        _body.Content = _steps[_step].Body;
        UpdateButtons();
        Dispatcher.BeginInvoke(DispatcherPriority.Input, () =>
        {
            if (IsLast) _phrase.Focus();
            else if (IsOwnershipStep) _password.Focus();
        });
    }

    private void UpdateButtons()
    {
        _back.Visibility = _step == 0 ? Visibility.Collapsed : Visibility.Visible;
        _back.IsEnabled = _cancel.IsEnabled = !_checking;
        _next.Content = IsLast
            ? (_extend ? "Extend" : "Confirm")
            : _step == 0 && _secondsLeft > 0 ? $"Next ({_secondsLeft})"
            : IsOwnershipStep ? "Verify" : "Next";
        _next.IsEnabled = !_checking && _steps[_step].CanContinue();
    }

    private async Task NextAsync()
    {
        if (!_next.IsEnabled) return;
        if (IsOwnershipStep && !_ownershipVerified)
        {
            int? pim = null;
            if (_askPim)
            {
                if (!int.TryParse(_pim.Password.Trim(), out var p) || p < Vault.MinPim || p > Vault.MaxPim)
                {
                    _passwordError.Text = $"The PIM is a number between {Vault.MinPim} and {Vault.MaxPim}.";
                    return;
                }
                pim = p;
            }
            _checking = true;
            _passwordError.Text = "Checking…";
            UpdateButtons();
            bool? ok;
            try { ok = await _main.VerifyMasterPasswordForConsentAsync(_password.Password, pim); }
            finally { _checking = false; }
            if (ok is null)
            {
                AppMessageBox.Show(this, "The vault is locked, so the safety limits were not changed.",
                    "Remove safety limits", MessageBoxButton.OK, MessageBoxImage.Warning);
                DialogResult = false;
                return;
            }
            if (ok == false)
            {
                _passwordError.Text = "Wrong master password or PIM.";
                _password.Clear();
                _pim.Clear();
                UpdateButtons();
                return;
            }
            _ownershipVerified = true;
            _password.Clear();
            _pim.Clear();
            _passwordError.Text = "";
        }
        if (IsLast) { DialogResult = true; return; }
        ShowStep(_step + 1);
    }

    // Helpers

    private static string RandomCode(int length) =>
        new(Enumerable.Range(0, length).Select(_ => CodeAlphabet[RandomNumberGenerator.GetInt32(CodeAlphabet.Length)]).ToArray());

    /// <summary>Upper case with single spaces, so "i accept the risk k7qm2x" matches</summary>
    private static string NormalizePhrase(string s) =>
        string.Join(' ', s.Trim().ToUpperInvariant().Split(' ', StringSplitOptions.RemoveEmptyEntries));

    private static TextBlock Para(string text) => new() { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 4) };

    private static TextBlock Heading(string text) => new() { Text = text, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 12, 0, 2) };

    private static TextBlock Bullet(string text) => new() { Text = "•  " + text, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(8, 3, 0, 0) };

    private static Border Warning(string text)
    {
        var t = new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, FontSize = 12 };
        t.SetResourceReference(TextBlock.ForegroundProperty, "DangerBrush");
        var b = new Border { CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 8, 12, 8), Margin = new Thickness(0, 14, 0, 0), Child = t };
        b.SetResourceReference(Border.BackgroundProperty, "DangerSoftBrush");
        return b;
    }
}

/// <summary>Small helper for the consent wizard</summary>
internal static class ConsentTextExtensions
{
    /// <summary>Gives a hint text the muted theme color</summary>
    public static TextBlock Muted(this TextBlock t)
    {
        t.SetResourceReference(TextBlock.ForegroundProperty, "MutedBrush");
        return t;
    }
}
