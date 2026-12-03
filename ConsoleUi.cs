using System.Diagnostics;
using System.Text;

namespace RdpPatch;

internal static class ConsoleUi
{
    private static readonly string[] SpinnerFrames =
    [
        "=   ",
        "==  ",
        " == ",
        "  ==",
        "   =",
        "  ==",
        " == ",
        "==  "
    ];
    private static readonly object ConsoleLock = new();
    private static bool _useColor = true;
    private static bool _isInteractive = true;

    public static void Initialize(bool disableColor = false)
    {
        _isInteractive = !Console.IsOutputRedirected;

        bool noColorEnv = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR"));
        _useColor = !disableColor && !noColorEnv && _isInteractive;

        if (_isInteractive)
        {
            try
            {
                Console.OutputEncoding = Encoding.UTF8;
            }
            catch
            {
                // Ignore if console host does not allow changing encoding.
            }

            Console.CancelKeyPress += (_, _) => RestoreTerminalState();
            AppDomain.CurrentDomain.ProcessExit += (_, _) => RestoreTerminalState();
        }
    }

    public static void Banner(string title, string version, string subtitle)
    {
        Console.WriteLine();
        WriteColored("  " + title, ConsoleColor.Cyan);
        WriteColored($"  v{version}", ConsoleColor.DarkGray);
        Console.WriteLine();
        WriteLineColored("  " + subtitle, ConsoleColor.Gray);
        Divider();
    }

    public static void Divider()
    {
        char ruleChar = _isInteractive ? '─' : '-';
        WriteLineColored("  " + new string(ruleChar, 56), ConsoleColor.DarkGray);
    }

    public static void KeyValue(string key, string value, ConsoleColor valueColor = ConsoleColor.White)
    {
        WriteColored($"  {key,-12}", ConsoleColor.DarkGray);
        WriteLineColored(value, valueColor);
    }

    public static void Section(int step, int total, string title)
    {
        Console.WriteLine();
        WriteColored($"  [{step}/{total}] ", ConsoleColor.Cyan);
        WriteLineColored(title, ConsoleColor.White);
    }

    public static void Info(string message)
    {
        WriteBadge("INFO", ConsoleColor.Cyan);
        WriteLineColored(message, ConsoleColor.Gray);
    }

    public static void Detail(string message)
    {
        WriteColored("         - ", ConsoleColor.DarkGray);
        WriteLineColored(message, ConsoleColor.Gray);
    }

    public static void Hint(string message)
    {
        WriteColored("         ", ConsoleColor.DarkGray);
        WriteLineColored(message, ConsoleColor.DarkGray);
    }

    public static void Success(string message)
    {
        WriteBadge(" OK ", ConsoleColor.Green);
        WriteLineColored(message, ConsoleColor.White);
    }

    public static void Warning(string message)
    {
        WriteBadge("WARN", ConsoleColor.Yellow);
        WriteLineColored(message, ConsoleColor.Yellow);
    }

    public static void Error(string message)
    {
        WriteBadge("FAIL", ConsoleColor.Red, useStdErr: true);
        WriteLineColored(message, ConsoleColor.Red, useStdErr: true);
    }

    public static void ErrorDetails(string details)
    {
        foreach (string line in details.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            WriteColored("         | ", ConsoleColor.DarkRed, useStdErr: true);
            WriteLineColored(line, ConsoleColor.Gray, useStdErr: true);
        }
    }

    public static async Task RunWithSpinnerAsync(string label, Func<Task> action)
    {
        var sw = Stopwatch.StartNew();

        if (!_isInteractive)
        {
            WriteBadge(" .. ", ConsoleColor.DarkCyan);
            Console.WriteLine(label);

            try
            {
                await action();
                sw.Stop();
                WriteBadge(" OK ", ConsoleColor.Green);
                Console.WriteLine($"{label} ({FormatElapsed(sw.Elapsed)})");
            }
            catch
            {
                sw.Stop();
                WriteBadge("FAIL", ConsoleColor.Red, useStdErr: true);
                Console.Error.WriteLine($"{label} ({FormatElapsed(sw.Elapsed)})");
                throw;
            }

            return;
        }

        using var cts = new CancellationTokenSource();
        int lastLength = 0;

        TrySetCursorVisible(false);

        Task spinnerTask = Task.Run(async () =>
        {
            int frame = 0;
            try
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    string elapsed = sw.Elapsed.TotalSeconds >= 1.0
                        ? $" ({FormatElapsed(sw.Elapsed)})"
                        : string.Empty;

                    lock (ConsoleLock)
                    {
                        string text = $"  [{SpinnerFrames[frame]}] {label}{elapsed}";
                        Console.Write('\r');
                        WriteBadge(SpinnerFrames[frame], ConsoleColor.Cyan, leadingSpaces: true);
                        WriteColored(label, ConsoleColor.Gray);
                        if (elapsed.Length > 0)
                        {
                            WriteColored(elapsed, ConsoleColor.DarkGray);
                        }

                        ClearTrailingChars(text.Length, ref lastLength);
                    }

                    frame = (frame + 1) % SpinnerFrames.Length;
                    await Task.Delay(90, cts.Token);
                }
            }
            catch (OperationCanceledException)
            {
                // Expected when action finishes.
            }
        });

        try
        {
            await action();
            sw.Stop();
            await StopSpinnerAsync(cts, spinnerTask);

            lock (ConsoleLock)
            {
                string elapsed = $" ({FormatElapsed(sw.Elapsed)})";
                string finalText = $"  [ OK ] {label}{elapsed}";
                Console.Write('\r');
                WriteBadge(" OK ", ConsoleColor.Green, leadingSpaces: true);
                WriteColored(label, ConsoleColor.White);
                WriteColored(elapsed, ConsoleColor.DarkGray);
                ClearTrailingChars(finalText.Length, ref lastLength);
                Console.WriteLine();
            }
        }
        catch
        {
            sw.Stop();
            await StopSpinnerAsync(cts, spinnerTask);

            lock (ConsoleLock)
            {
                string elapsed = $" ({FormatElapsed(sw.Elapsed)})";
                string finalText = $"  [FAIL] {label}{elapsed}";
                Console.Write('\r');
                WriteBadge("FAIL", ConsoleColor.Red, leadingSpaces: true);
                WriteColored(label, ConsoleColor.Red);
                WriteColored(elapsed, ConsoleColor.DarkGray);
                ClearTrailingChars(finalText.Length, ref lastLength);
                Console.WriteLine();
            }

            throw;
        }
        finally
        {
            TrySetCursorVisible(true);
        }
    }

    public static void PrintUsage()
    {
        Console.WriteLine();
        WriteLineColored("  USAGE", ConsoleColor.Cyan);
        Console.Write("    rdpp ");
        WriteLineColored("[options]", ConsoleColor.DarkGray);
        Console.WriteLine();

        WriteLineColored("  OPTIONS", ConsoleColor.Cyan);
        WriteOption("-c, --check, --dry-run", "Inspect termsrv.dll without making any changes");
        WriteOption("--file=<path>", "Inspect a specific termsrv.dll instead of the system one (check only)");
        WriteOption("--no-sfc", "Skip the SFC restore step before patching");
        WriteOption("--no-color", "Disable ANSI/console colors");
        WriteOption("-h, --help", "Show this help message");
        Console.WriteLine();

        WriteLineColored("  EXAMPLES", ConsoleColor.Cyan);
        WriteColored($"    {"rdpp --check",-24}", ConsoleColor.White);
        WriteLineColored("Check if the installed termsrv.dll is supported", ConsoleColor.DarkGray);
        WriteColored($"    {"rdpp",-24}", ConsoleColor.White);
        WriteLineColored("Apply patch (requires elevated terminal)", ConsoleColor.DarkGray);
        Console.WriteLine();
    }

    private static void WriteOption(string flag, string description)
    {
        WriteColored($"    {flag,-24}", ConsoleColor.White);
        WriteLineColored(description, ConsoleColor.Gray);
    }

    private static void WriteBadge(string label, ConsoleColor color, bool useStdErr = false, bool leadingSpaces = true)
    {
        TextWriter writer = useStdErr ? Console.Error : Console.Out;
        string prefix = leadingSpaces ? "  [" : "[";

        if (!_useColor)
        {
            writer.Write($"{prefix}{label}] ");
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;
        try
        {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            writer.Write(prefix);
            Console.ForegroundColor = color;
            writer.Write(label);
            Console.ForegroundColor = ConsoleColor.DarkGray;
            writer.Write("] ");
        }
        finally
        {
            Console.ForegroundColor = previous;
        }
    }

    private static void WriteColored(string text, ConsoleColor color, bool useStdErr = false)
    {
        TextWriter writer = useStdErr ? Console.Error : Console.Out;

        if (!_useColor)
        {
            writer.Write(text);
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;
        try
        {
            Console.ForegroundColor = color;
            writer.Write(text);
        }
        finally
        {
            Console.ForegroundColor = previous;
        }
    }

    private static void WriteLineColored(string text, ConsoleColor color, bool useStdErr = false)
    {
        TextWriter writer = useStdErr ? Console.Error : Console.Out;

        if (!_useColor)
        {
            writer.WriteLine(text);
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;
        try
        {
            Console.ForegroundColor = color;
            writer.WriteLine(text);
        }
        finally
        {
            Console.ForegroundColor = previous;
        }
    }

    private static async Task StopSpinnerAsync(CancellationTokenSource cts, Task spinnerTask)
    {
        await cts.CancelAsync();
        await spinnerTask;
    }

    private static void ClearTrailingChars(int currentLength, ref int lastLength)
    {
        if (currentLength < lastLength)
        {
            Console.Write(new string(' ', lastLength - currentLength));
        }

        lastLength = currentLength;
    }

    private static string FormatElapsed(TimeSpan elapsed)
    {
        return elapsed.TotalSeconds < 1.0
            ? $"{elapsed.TotalMilliseconds:F0}ms"
            : $"{elapsed.TotalSeconds:F1}s";
    }

    private static void TrySetCursorVisible(bool visible)
    {
        if (!_isInteractive)
        {
            return;
        }

        try
        {
            Console.CursorVisible = visible;
        }
        catch
        {
            // Some terminals do not support toggling cursor visibility.
        }
    }

    private static void RestoreTerminalState()
    {
        TrySetCursorVisible(true);
        if (_useColor)
        {
            try
            {
                Console.ResetColor();
            }
            catch
            {
                // Ignore during process teardown.
            }
        }
    }
}
