using System.IO;
using System.Windows;

namespace Phrasia;

/// <summary>Built-in help: the header "Help" button and F1, which opens the topic for the current screen</summary>
public partial class MainWindow
{
    /// <summary>Opens the Help window at a topic ("vault", "settings#backups" …)</summary>
    internal void ShowHelp(string target) => HelpWindow.Open(this, target);

    private void Help_Click(object sender, RoutedEventArgs e) => ShowHelp(CurrentHelpTopic());

    /// <summary>The help topic that fits what is on screen right now</summary>
    private string CurrentHelpTopic()
    {
        if (MainTabs.SelectedItem != VaultTab) return "generator";
        if (_vault is not null) return "vault";
        return File.Exists(Vault.DefaultPath) ? "unlocking" : "first-vault";
    }
}
