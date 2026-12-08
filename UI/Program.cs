namespace Phrasia;

/// <summary>Process entry point</summary>
public static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        Velopack.VelopackApp.Build()
            .OnRestarted(_ => ReleaseNotes.MarkRestartedAfterUpdate()) // started right after an update was applied
            .Run();

        var app = new App();
        app.InitializeComponent();
        app.Run();
    }
}
