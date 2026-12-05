using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Themes.Fluent;

namespace Ps3PupExtractor
{
    public class App : Application
    {
        public override void Initialize()
        {
            Styles.Add(new FluentTheme());
        }

        public override void OnFrameworkInitializationCompleted()
        {
            if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            {
                var win = new MainWindow();
                var args = desktop.Args;
                if (args != null && args.Length >= 1)
                    win.Opened += (_, _) => win.SetPup(args[0]);
                desktop.MainWindow = win;
            }
            base.OnFrameworkInitializationCompleted();
        }
    }
}
