using LogAnalyzer.Web.Data;
using LogAnalyzer.Web.Models;
using LogAnalyzer.Web.Services;
using LogAnalyzer.Web.ViewModels;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace LogAnalyzer.Web.Controllers;

/// <summary>Incidents: related alerts of one attacker or computer. Everybody can read them, SOC 2 and admins work on them.</summary>
public class IncidentsController(AppDbContext db, UserManager<AppUser> userManager, IAuditLog audit, ILogger<IncidentsController> logger) : Controller
{
    [HttpGet]
    public async Task<IActionResult> Index(string? view, CancellationToken ct)
    {
        view = view is "closed" or "all" ? view : "open";
        var query = db.Incidents.AsNoTracking().Include(i => i.AssignedTo).Where(i => i.Alerts.Any());
        if (view == "open")
            query = query.Where(i => i.Status != IncidentStatus.Closed);
        else if (view == "closed")
            query = query.Where(i => i.Status == IncidentStatus.Closed);
        ViewBag.View = view;
        return View(await query.OrderByDescending(i => i.RiskScore).ThenByDescending(i => i.LastSeen).ThenBy(i => i.Id).Take(200).ToListAsync(ct));
    }

    [HttpGet]
    public async Task<IActionResult> Details(int id, CancellationToken ct)
    {
        var incident = await db.Incidents.AsNoTracking().Include(i => i.AssignedTo).FirstOrDefaultAsync(i => i.Id == id, ct);
        if (incident is null)
            return NotFound();
        return View(new IncidentViewModel
        {
            Incident = incident,
            Alerts = await db.Alerts.AsNoTracking().Include(a => a.Rule).Include(a => a.LogFile).Where(a => a.IncidentId == id)
                .OrderBy(a => a.FirstSeen).ThenBy(a => a.Id).ToListAsync(ct),
            IpInfo = await db.IpInfos.AsNoTracking().FirstOrDefaultAsync(x => x.Ip == incident.Entity, ct),
            CanEdit = await IsSoc2Async()
        });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Update(int id, IncidentStatus status, string? notes, bool assignToMe, CancellationToken ct)
    {
        if (!await IsSoc2Async())
            return Forbid();
        var incident = await db.Incidents.FirstOrDefaultAsync(i => i.Id == id, ct);
        if (incident is null)
            return NotFound();
        if (!ModelState.IsValid || !Enum.IsDefined(status) || notes is { Length: > 4000 })
        {
            TempData["Error"] = "The incident was not changed: choose a status and keep the notes under 4,000 characters.";
            return RedirectToAction(nameof(Details), new { id });
        }
        incident.Status = status;
        incident.Notes = string.IsNullOrWhiteSpace(notes) ? null : notes.Trim();
        if (assignToMe)
            incident.AssignedToId = userManager.GetUserId(User);
        incident.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync("Incident.Update", $"#{id} {incident.Entity}", $"status {status}{(assignToMe ? ", assigned to " + User.Identity?.Name : "")}", ct);
        logger.LogInformation("User {User} updated incident {Id}: {Status}", User.Identity?.Name, id, status);
        TempData["Success"] = "Incident saved.";
        return RedirectToAction(nameof(Details), new { id });
    }

    private async Task<bool> IsSoc2Async() =>
        SocPermissions.IsSoc2(User.IsInRole(Roles.Admin), (await userManager.GetUserAsync(User))?.Tier);
}
