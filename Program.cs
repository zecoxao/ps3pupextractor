using System;
using Avalonia;

namespace Ps3PupExtractor
{
    internal static class Program
    {
        [STAThread]
        public static void Main(string[] args)
        {
            // Headless CLI: --cli <pup> <outDir> [--dev-flash]  (enables golden/scripted extraction)
            if (args.Length >= 3 && args[0] == "--cli")
            {
                bool devFlash = System.Array.IndexOf(args, "--dev-flash") >= 0;
                try { Exploder.Explode(args[1], args[2], devFlash, System.Console.Error.WriteLine); System.Environment.Exit(0); }
                catch (Exception ex) { System.Console.Error.WriteLine("ERROR: " + ex.Message); System.Environment.Exit(1); }
                return;
            }
            BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }

        public static AppBuilder BuildAvaloniaApp()
            => AppBuilder.Configure<App>()
                .UsePlatformDetect()
                .LogToTrace();
    }
}
