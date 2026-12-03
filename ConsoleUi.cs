using System.Diagnostics;
using System.Text;

namespace RdpPatch;

internal static class ConsoleUi
{
    #region Constants and Fields

    private static readonly string[] spinnerFrames = [
        "=   ",
        "==  ",
        " == ",
        "  ==",
        "   =",
        "  ==",
        " == ",
        "==  "
    ];

    private static readonly object consoleLock = new();
    private static bool useColor = true;
    private static bool isInteractive = true;

    #endregion

    public static void Initialize(bool disableColor = false)
    {
        isInteractive = !Console.IsOutputRedirected;

        bool noColorEnv = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR"));
        useColor = !disableColor && !noColorEnv && isInteractive;

        if (isInteractive) {
            try {
                Console.OutputEncoding = Encoding.UTF8;
            } catch {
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
        char ruleChar = isInteractive ? '─' : '-';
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
        foreach (string line in details.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)) {
            WriteColored("         | ", ConsoleColor.DarkRed, useStdErr: true);
            WriteLineColored(line, ConsoleColor.Gray, useStdErr: true);
        }
    }

    public static async Task RunWithSpinnerAsync(string label, Func<Task> action)
    {
        var sw = Stopwatch.StartNew();

        if (!isInteractive) {
            WriteBadge(" .. ", ConsoleColor.DarkCyan);
            Console.WriteLine(label);

            try {
                await action();
                sw.Stop();
                WriteBadge(" OK ", ConsoleColor.Green);
                Console.WriteLine($"{label} ({FormatElapsed(sw.Elapsed)})");
            } catch {
                sw.Stop();
                WriteBadge("FAIL", ConsoleColor.Red, useStdErr: true);
                Console.Error.WriteLine($"{label} ({FormatElapsed(sw.Elapsed)})");
                throw;
            }

            return;
        }

        using var cts = new CancellationTokenSource();
        var lastLength = 0;

        TrySetCursorVisible(false);

        Task spinnerTask = Task.Run(async () =>
        {
            var frame = 0;

            try {
                while (!cts.Token.IsCancellationRequested) {
                    string elapsed = sw.Elapsed.TotalSeconds >= 1.0
                        ? $" ({FormatElapsed(sw.Elapsed)})"
                        : string.Empty;

                    lock (consoleLock) {
                        var text = $"  [{spinnerFrames[frame]}] {label}{elapsed}";
                        Console.Write('\r');
                        WriteBadge(spinnerFrames[frame], ConsoleColor.Cyan, leadingSpaces: true);
                        WriteColored(label, ConsoleColor.Gray);

                        if (elapsed.Length > 0) {
                            WriteColored(elapsed, ConsoleColor.DarkGray);
                        }

                        ClearTrailingChars(text.Length, ref lastLength);
                    }

                    frame = (frame + 1) % spinnerFrames.Length;
                    await Task.Delay(90, cts.Token);
                }
            } catch (OperationCanceledException) {
                // Expected when action finishes.
            }
        });

        try {
            await action();
            sw.Stop();
            await StopSpinnerAsync(cts, spinnerTask);

            lock (consoleLock) {
                var elapsed = $" ({FormatElapsed(sw.Elapsed)})";
                var finalText = $"  [ OK ] {label}{elapsed}";
                Console.Write('\r');
                WriteBadge(" OK ", ConsoleColor.Green, leadingSpaces: true);
                WriteColored(label, ConsoleColor.White);
                WriteColored(elapsed, ConsoleColor.DarkGray);
                ClearTrailingChars(finalText.Length, ref lastLength);
                Console.WriteLine();
            }
        } catch {
            sw.Stop();
            await StopSpinnerAsync(cts, spinnerTask);

            lock (consoleLock) {
                var elapsed = $" ({FormatElapsed(sw.Elapsed)})";
                var finalText = $"  [FAIL] {label}{elapsed}";
                Console.Write('\r');
                WriteBadge("FAIL", ConsoleColor.Red, leadingSpaces: true);
                WriteColored(label, ConsoleColor.Red);
                WriteColored(elapsed, ConsoleColor.DarkGray);
                ClearTrailingChars(finalText.Length, ref lastLength);
                Console.WriteLine();
            }

            throw;
        } finally {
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

        if (!useColor) {
            writer.Write($"{prefix}{label}] ");
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;

        try {
            Console.ForegroundColor = ConsoleColor.DarkGray;
            writer.Write(prefix);
            Console.ForegroundColor = color;
            writer.Write(label);
            Console.ForegroundColor = ConsoleColor.DarkGray;
            writer.Write("] ");
        } finally {
            Console.ForegroundColor = previous;
        }
    }

    private static void WriteColored(string text, ConsoleColor color, bool useStdErr = false)
    {
        TextWriter writer = useStdErr ? Console.Error : Console.Out;

        if (!useColor) {
            writer.Write(text);
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;

        try {
            Console.ForegroundColor = color;
            writer.Write(text);
        } finally {
            Console.ForegroundColor = previous;
        }
    }

    private static void WriteLineColored(string text, ConsoleColor color, bool useStdErr = false)
    {
        TextWriter writer = useStdErr ? Console.Error : Console.Out;

        if (!useColor) {
            writer.WriteLine(text);
            return;
        }

        ConsoleColor previous = Console.ForegroundColor;

        try {
            Console.ForegroundColor = color;
            writer.WriteLine(text);
        } finally {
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
        if (currentLength < lastLength) {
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
        if (!isInteractive) {
            return;
        }

        try {
            Console.CursorVisible = visible;
        } catch {
            // Some terminals do not support toggling cursor visibility.
        }
    }

    private static void RestoreTerminalState()
    {
        TrySetCursorVisible(true);

        if (useColor) {
            try {
                Console.ResetColor();
            } catch {
                // Ignore during process teardown.
            }
        }
    }
}