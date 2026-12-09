using LogAnalyzer.Web.Models;

namespace LogAnalyzer.Web.Data;

public static partial class DbSeeder
{
    /// <summary>
    /// Built-in rules for Windows event logs (seeded once, also used by the unit tests).
    /// PLACEHOLDER: filled by the Windows event-log work package.
    /// </summary>
    public static IEnumerable<DetectionRule> DefaultWindowsRules() => [];
}
