using LogAnalyzer.Web.Data;

namespace LogAnalyzer.Web.Services.Correlation;

/// <summary>
/// After detection: decides the outcome of each alert (blocked, attempted, possibly successful, successful) and groups
/// related alerts into incidents with a risk score. Called by the worker for every analysed file; never fails the file.
/// PLACEHOLDER: implemented by the outcomes-and-incidents work package.
/// </summary>
public sealed class CorrelationService(AppDbContext db, ILogger<CorrelationService> logger)
{
    public Task UpdateAsync(int logFileId, CancellationToken ct)
    {
        _ = db;
        logger.LogDebug("Correlation for log file {Id} is not implemented yet", logFileId);
        return Task.CompletedTask;
    }
}
