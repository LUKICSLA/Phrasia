namespace Phrasia;

/// <summary>Process entry point. Velopack must run first: when Setup.exe or an update launches Phrasia with an
/// install/update/uninstall hook argument, <see cref="Velopack.VelopackApp.Run"/> handles it and exits the
/// process before any window opens. In a normal start it returns immediately.</summary>
public static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        Velopack.VelopackApp.Build().Run();

        var app = new App();
        app.InitializeComponent();
        app.Run();
    }
}
