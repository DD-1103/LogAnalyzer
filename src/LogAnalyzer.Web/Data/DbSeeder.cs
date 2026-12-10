using LogAnalyzer.Web.Models;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace LogAnalyzer.Web.Data;

public static class Roles
{
    public const string Admin = "Admin";
    public const string Analyst = "Analyst";
}

public static partial class DbSeeder
{
    public static async Task SeedAsync(IServiceProvider services)
    {
        using var scope = services.CreateScope();
        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<AppDbContext>();
        var config = sp.GetRequiredService<IConfiguration>();
        var logger = sp.GetRequiredService<ILoggerFactory>().CreateLogger("DbSeeder");

        // Apply new migrations only when there are any. Checking first keeps normal start-ups quiet and fast
        // (MigrateAsync always takes a database lock and logs "Acquiring an exclusive lock for migration application").
        // Database:MigrateOnStartup = false: the app account needs no DDL rights; run `dotnet ef database update`
        // (or a migration script) with a separate admin account instead.
        var pending = (await db.Database.GetPendingMigrationsAsync()).ToList();
        if (pending.Count > 0)
        {
            if (!config.GetValue("Database:MigrateOnStartup", true))
            {
                logger.LogCritical("The database is missing migrations ({Migrations}) and Database:MigrateOnStartup is off. " +
                                   "Apply them with an account that has DDL rights.", string.Join(", ", pending));
                throw new InvalidOperationException("Database schema is out of date.");
            }
            logger.LogInformation("Updating the database: {Migrations}", string.Join(", ", pending));
            await db.Database.MigrateAsync();
        }

        // Roles
        var roleManager = sp.GetRequiredService<RoleManager<IdentityRole>>();
        foreach (var role in new[] { Roles.Admin, Roles.Analyst })
        {
            if (!await roleManager.RoleExistsAsync(role))
                await roleManager.CreateAsync(new IdentityRole(role));
        }

        // First admin account and, in development, a demo analyst account. E-mail and password come from
        // user-secrets or environment variables (SeedAdmin__Email / SeedAdmin__Password), never from files in git.
        // Created only if missing, never overwritten; the user must choose a new password at the first login.
        var userManager = sp.GetRequiredService<UserManager<AppUser>>();
        await SeedUserAsync(userManager, config, "SeedAdmin", "Administrator", Roles.Admin, logger);
        if (sp.GetRequiredService<IHostEnvironment>().IsDevelopment())
            await SeedUserAsync(userManager, config, "SeedAnalyst", "Demo Analyst", Roles.Analyst, logger);

        if ((await userManager.GetUsersInRoleAsync(Roles.Admin)).Count == 0)
            logger.LogWarning("There is no administrator account. Set SeedAdmin:Email and SeedAdmin:Password " +
                              "(user-secrets or the environment variables SeedAdmin__Email / SeedAdmin__Password) and restart.");

        // Default detection rules for web, firewall and Windows logs. Each default is added once: its name is recorded
        // in SeededRules, so new defaults reach existing databases while a default an admin deleted does not come back.
        // A name that is already taken is skipped, so rules an admin created or edited are never overwritten.
        // (The Isolation Forest anomaly rule is inserted by the AnomalyDetection migration.)
        var added = await AddNewDefaultsAsync(db, AllDefaultRules());
        if (added.Count > 0)
        {
            var names = string.Join(", ", added);
            db.AuditEntries.Add(new AuditEntry
            {
                UserName = "system", Action = "Rule.AddDefaults", Target = $"{added.Count} rules",
                Details = names.Length > 1900 ? names[..1900] : names
            });
            await db.SaveChangesAsync();
            logger.LogInformation("Added {Count} default detection rules: {Rules}", added.Count, string.Join(", ", added));
        }

        // Corrected defaults: a rule that still is exactly an older default gets the current text and filters. A rule an
        // admin changed in any way (also only its threshold) is left alone; on / off is kept.
        var upgraded = UpgradeUntouchedDefaults(await db.DetectionRules.Where(r => r.AppliesTo != LogSource.WindowsEvent).ToListAsync());
        if (upgraded.Count > 0)
        {
            foreach (var name in upgraded)
                db.AuditEntries.Add(new AuditEntry
                {
                    UserName = "system", Action = "Rule.Upgrade", Target = name,
                    Details = "Unchanged default rule replaced by its current version. Re-run detection to apply it to existing files."
                });
            await db.SaveChangesAsync();
            logger.LogInformation("Updated {Count} unchanged default rules: {Rules}", upgraded.Count, string.Join(", ", upgraded));
        }
    }

    private static async Task SeedUserAsync(UserManager<AppUser> userManager, IConfiguration config,
        string section, string fullName, string role, ILogger logger)
    {
        var email = config[$"{section}:Email"];
        var password = config[$"{section}:Password"];
        if (string.IsNullOrWhiteSpace(email) || string.IsNullOrWhiteSpace(password)
            || await userManager.FindByEmailAsync(email) is not null)
            return;

        var user = new AppUser
        {
            UserName = email, Email = email, EmailConfirmed = true, FullName = fullName, MustChangePassword = true
        };
        var result = await userManager.CreateAsync(user, password);
        if (result.Succeeded)
            await userManager.AddToRoleAsync(user, role);
        else
            logger.LogError("Could not create seed user {Section}: {Errors}", section,
                string.Join("; ", result.Errors.Select(e => e.Description)));
    }

    /// <summary>The six built-in rules (also used by the benchmark tool and the unit tests).</summary>
    public static IEnumerable<DetectionRule> DefaultRules() =>
    [
        new()
        {
            Name = "SQL injection signatures",
            Description = "SQL injection in the path, any parameter, the user agent or the referrer. Reads the value as SQL " +
                          "(does it break out of a quote or number and go on with a query?), so encodings, comments and spelling do not hide it.",
            AttackType = AttackType.SqlInjection, Severity = Severity.High, Kind = RuleKind.Analyzer,
            Field = RuleField.Url, Pattern = "sqli"
        },
        new()
        {
            Name = "XSS signatures",
            Description = "Cross-site scripting in the path, any parameter, the user agent or the referrer: markup or script URLs that run code.",
            AttackType = AttackType.Xss, Severity = Severity.Medium, Kind = RuleKind.Analyzer,
            Field = RuleField.Url, Pattern = "xss"
        },
        new()
        {
            Name = "Path traversal / LFI",
            Description = "Directory traversal, system files and PHP stream wrappers in the URL (local file inclusion).",
            AttackType = AttackType.PathTraversal, Severity = Severity.High, Kind = RuleKind.Signature,
            Field = RuleField.Url,
            Pattern = @"(?i)(\.\.[/\\]|\.\.;/|[/\\]\.\.([/\\]|$)|/etc/(passwd|shadow|group|hosts|hostname|issue|crontab|ssh/|nginx/|apache2/|mysql/)|/proc/(self|version|cpuinfo|\d+/)|\b(boot|win|system)\.ini|[=/\\]c:[/\\]|/windows/system32|\\windows\\|web-inf/|(php|expect|phar|zip|zlib|data|glob)://|/var/(log|www)/)"
        },
        new()
        {
            Name = "Known scanner user agents",
            Description = "Requests from well-known automated attack and scanning tools.",
            AttackType = AttackType.Scanner, Severity = Severity.Medium, Kind = RuleKind.Signature,
            Field = RuleField.UserAgent,
            Pattern = @"(?i)(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|dirb\b|dirsearch|feroxbuster|wfuzz|ffuf|fuzz faster|\bhydra\b|acunetix|nessus|openvas|greenbone|zgrab|nuclei|wpscan|httpx - |netsparker|invicti|burp|arachni|w3af|skipfish|whatweb|joomscan|droopescan|commix|xsstrike|dalfox|jaeles|metasploit|havij|qualys|detectify|webinspect|appscan|zaproxy|owasp|naabu|katana|antsword|interactsh|\.oast\.)"
        },
        new()
        {
            Name = "Login brute force",
            Description = "Many POST requests to login endpoints from one IP in a short time.",
            AttackType = AttackType.BruteForce, Severity = Severity.High, Kind = RuleKind.Threshold,
            MethodFilter = "POST", PathPattern = @"(?i)(login|signin|wp-login\.php|auth|xmlrpc\.php)",
            Threshold = 20, WindowSeconds = 60
        },
        new()
        {
            Name = "Directory enumeration",
            Description = "High number of 404 responses from one IP in a short time.",
            AttackType = AttackType.DirectoryEnumeration, Severity = Severity.Medium, Kind = RuleKind.Threshold,
            StatusFilter = 404, Threshold = 50, WindowSeconds = 60
        },
        .. MoreWebRules()
    ];

    /// <summary>
    /// More web attack families (added once to existing databases as well). Url = decoded URL, Request = decoded URL,
    /// user agent and referrer. All patterns run on the linear NonBacktracking engine (unit-tested).
    /// </summary>
    private static IEnumerable<DetectionRule> MoreWebRules()
    {
        static DetectionRule Web(string name, AttackType type, Severity severity, RuleField field, string description, string pattern) => new()
        {
            Name = name, AttackType = type, Severity = severity, Kind = RuleKind.Signature, Field = field,
            Description = description, Pattern = "(?i)(" + pattern + ")"
        };

        yield return Web("Command injection", AttackType.CommandInjection, Severity.Critical, RuleField.Request,
            "Shell commands chained into a parameter, e.g. ;id, |cat /etc/passwd, $(whoami), also the Shellshock header attack.",
            @"([;|`\n\r]|\$\(|&&|&\s)\s*(/(usr/)?s?bin/)?((id|whoami|uname|ifconfig|ipconfig|netstat|hostname|pwd|ls|env|systeminfo)\s*($|[;|&`)#\x1f]|\s-|\s/)|(cat|head|tail|rm|type|dir|more|chmod)\s+([/~.$*\\-]|c:)|(wget|curl)\s+(-|http|ftp|\d)|(nc|ncat|netcat)\s+(-|\d)|(ba|z|k|da)?sh\s+(-|/)|ping\s+(-|\d)|sleep\s+\d|(python\d?|perl|ruby|php)\s+-|nslookup\s|net\s+user)"
            + @"|\$\{?ifs\b|/bin/(ba|da|z|k)?sh\b|cmd(\.exe)?\s*/c\s|powershell(\.exe)?\s+-(e|enc|nop|w|c)|\(\)\s*\{[^}]{0,30}\}?\s*;");
        yield return Web("Code injection", AttackType.CodeInjection, Severity.Critical, RuleField.Request,
            "PHP or script code in a request: <?php, eval($...), system('...'), phpinfo(), php.ini overrides.",
            @"<\?(php|=)|\b(eval|assert|system|passthru|shell_exec|popen|proc_open|call_user_func|create_function|include|require)\([""'$]|\beval\(\w|base64_decode\s*\(|phpinfo\s*\(\s*\)|(allow_url_include|auto_prepend_file|disable_functions)\s*[=%]|\$_(get|post|request|cookie|server)\b");
        yield return Web("Template injection (SSTI)", AttackType.TemplateInjection, Severity.High, RuleField.Request,
            "Template expressions that a server-side engine would run, e.g. {{7*7}} or {{config.__class__}}.",
            @"(\{\{|\$\{|#\{|<%=)\s*'?\d+'?\s*[*+-]\s*'?\d+|\{\{.{0,200}(__\w+__|config|request\.|self\.|cycler|lipsum|joiner|\|\s*attr|getattr|_self)|\{%.{0,100}(import|include|for|set|debug)|<%.{0,100}%>|freemarker\.template|#set\s*\(\s*\$|\*\{.{0,60}T\(|__\$\{");
        yield return Web("JNDI / expression injection (Log4Shell)", AttackType.JndiInjection, Severity.Critical, RuleField.Request,
            "Log4Shell lookups (also obfuscated), Struts OGNL, Spring4Shell and Java expression language.",
            @"\$\{[^}]{0,60}(jndi:|lower:|upper:|env:|sys:|java:|date:|main:|ctx:|::-)|\$\{\$\{|jndi:(ldap|rmi|dns|nis|iiop|corba|http)|[%$]\{\s*[(#@]|#_memberaccess|@java\.lang|java\.lang\.(runtime|processbuilder)|getruntime\(\)|class\.module\.classloader|class\.classloader|ognl\.ognlcontext|T\(java");
        yield return Web("Server-side request forgery (SSRF)", AttackType.Ssrf, Severity.High, RuleField.Url,
            "A parameter makes the server fetch an internal or cloud-metadata address, or uses gopher:// / file:// style URLs.",
            @"169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::|=[^&]{0,20}(gopher|dict|ldaps?|tftp|jar|netdoc|file|sftp)://?|=\s*(https?:)?//([^/&@]{0,40}@)?(localhost|127\.|0\.0\.0\.0|0/|10\.\d{1,3}\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|\[(::|f[cde])|0x[0-9a-f]{6,8}|0177\.|2130706433|[^/&]{1,60}\.(nip\.io|xip\.io|sslip\.io|internal|local)\b)");
        yield return Web("XML external entity (XXE)", AttackType.Xxe, Severity.High, RuleField.Request,
            "XML document type or entity definitions in a request.",
            @"<!doctype[^>]{0,200}(\[|system|public)|<!entity|xi:include|<!\[cdata\[");
        yield return Web("NoSQL injection", AttackType.NoSqlInjection, Severity.High, RuleField.Url,
            "MongoDB-style operators in a parameter, e.g. password[$ne]=x.",
            @"\[\$(ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|or|and|not)\]|[""']\$(ne|eq|gt|gte|lt|lte|in|nin|regex|where|or|and|not|exists)[""']\s*:|\$where\b|['""]\s*;\s*return\s+(true|this)|['""]\s*\|\|\s*(this\.|1\s*==\s*1)|this\.(password|username)");
        yield return Web("LDAP injection", AttackType.LdapInjection, Severity.High, RuleField.Url,
            "LDAP filter syntax in a parameter, e.g. *)(uid=*).",
            @"\*\s*\)\s*\(|\)\s*\(\s*[|&!]|\(\s*[|&]\s*\(\s*\w+\s*=|\(objectclass=|\)\s*\(\s*(uid|cn|mail|user|password|samaccountname)\s*=|\*\)\)%?");
        yield return Web("CRLF injection", AttackType.CrlfInjection, Severity.Medium, RuleField.Url,
            "Line breaks in the URL followed by an HTTP header (response splitting).",
            @"[\r\n]+\s*(set-cookie|location|content-(type|length|security-policy)|x-[a-z-]{2,30}|refresh|host|http/\d)\s*[:/.]");
        yield return Web("Open redirect", AttackType.OpenRedirect, Severity.Low, RuleField.Url,
            "A redirect parameter that points to another site. Legitimate log-in redirects can look the same: check the target.",
            @"[?&](url|uri|next|redir|redirect|redirect_?ur[il]|return|return_?to|return_?url|rurl|dest|destination|continue|goto|target|out|forward|checkout_url|success_url|callback)=\s*((https?:)?\s*[/\\]{2,}|https?:[^/]|/\\)");
        yield return Web("Web shell access", AttackType.WebShell, Severity.Critical, RuleField.Url,
            "Requests to known web shells, or commands passed to a script. Status 200 here means the server may already be compromised.",
            @"/(c99|r57|b374k|wso\d*|alfa|webshell|web-shell|backdoor|antak|aspxspy|p0wny|weevely|indoxploit|shell|cmd|cmdasp|chopper)[\w.-]{0,20}\.(php\d?|phtml|aspx?|jspx?|cfm)|\.(php\d?|phtml|aspx?|jspx?|cgi)\?([^ ]{0,200}&)?(cmd|exec|command|execute|shell|run|system)=\w|/(uploads?|files?|media|tmp|cache|images?)/[^?]{0,200}\.(php\d|phtml|php|jspx?|aspx?)(\?|$)");
        yield return Web("Sensitive file probing", AttackType.SensitiveFileAccess, Severity.Medium, RuleField.Url,
            "Requests for secrets, backups, version-control data and server internals. Status 200 means data may have leaked.",
            @"/\.(git(/|$|\?|config)|env|svn|hg/|aws|ssh|htpasswd|htaccess|ds_store|npmrc|docker|vscode|idea|bash_history|mysql_history|kube|config/|netrc|pgpass)|/(wp-config|configuration|config|settings|database|localsettings|secrets|credentials)\.(php|inc|yml|yaml|json|xml|ini|bak|old)([.~]?\w{0,5})?(\?|$)|\.(bak|old|swp|save|orig|sql|pem|key|p12|pfx|kdbx|mdb|sqlite|db)(\.(gz|zip|bz2))?(\?|$)|/(backups?|dump|site|www|database|db)[\w-]{0,20}\.(zip|tar|tgz|gz|7z|rar|sql)|/(php)?info\.php|/phpinfo|/server-(status|info)\b|/web\.config|/id_(rsa|dsa|ecdsa|ed25519)|/actuator/(env|heapdump|beans|configprops|mappings|threaddump)|/(composer|package-lock|yarn)\.(json|lock)|/docker-compose|/dockerfile|/crossdomain\.xml|/elmah\.axd|/trace\.axd");
        yield return Web("Known exploit (CVE)", AttackType.ExploitAttempt, Severity.High, RuleField.Url,
            "URL of a publicly known exploit: Citrix, F5, Exchange ProxyShell, Fortinet, Pulse, PHPUnit, ThinkPHP, Laravel, Apache, Grafana, routers ...",
            @"/vpns?/(\.\./|portal/|cfg/)|/tmui/login\.jsp|/mgmt/tm/util/bash|autodiscover\.json\?[^ ]{0,100}@|/ecp/\w{1,20}\.js|/remote/(fgt_lang|logincheck|hostcheck_validate)|sslvpn_websession|/dana-na/|eval-stdin\.php|invokefunction|think\\app|/cgi-bin/[^ ]{0,10}\.(\.|%2e)/|/cgi-bin/(luci|jarrewrite|test-cgi|php)\b|/public/plugins/[^ ]{0,60}\.\.|/actuator/gateway|/_ignition/|/solr/admin|/wls-wsat/|/console/(css|images)/|console\.portal|/manager/html|/boaform/|/hnap1|/gponform/|/setup\.cgi|/shell\?cd|/\$\{|element_parents|/api/jsonws/invoke|/webtools/control|/cscot|/geoserver/(wfs|ows)|/reportserver|/owa/auth/x|/rest/tinymce|/pages/doenterpagevariables|/spring\.cloud|/functionrouter|/mifs/|/vsphere-client|/ui/vropspluginui|/struts2?/|/jmx-console|/invoker/|/wp-content/plugins/[^ ]{0,100}\.\.|/xmlrpc\.php\?rsd|/hudson|/script\b.{0,5}$|/pma/|/phpmyadmin");
        yield return Web("Remote file inclusion", AttackType.RemoteFileInclusion, Severity.High, RuleField.Url,
            "A page or file parameter that points to another server.",
            @"[?&](page|file|include|inc|template|path|document|doc|module|load|view|dir|lang|content|conf|root|layout|src|p)=\s*(https?:|ftps?:|\\\\|//)|=\s*(https?|ftps?)://[^&]{1,200}\.(txt|php|phtml|inc|sh)\?*(&|$)");
    }

    /// <summary>Previous versions of changed web defaults: untouched copies in existing databases are upgraded. Do not edit.</summary>
    public static IEnumerable<DetectionRule> SupersededWebRules() =>
    [
        new()
        {
            Name = "SQL injection signatures",
            Description = "Common SQL injection payloads in the request URL.",
            AttackType = AttackType.SqlInjection, Severity = Severity.High, Kind = RuleKind.Signature,
            Field = RuleField.Url,
            Pattern = @"(?i)(union(\s|\+|%20)+(all(\s|\+|%20)+)?select|'\s*or\s*'?\d+'?\s*=\s*'?\d+|(\s|\+|%20)or(\s|\+|%20)+1=1|sleep\s*\(\s*\d+\s*\)|benchmark\s*\(|information_schema|xp_cmdshell|;\s*drop\s+table|--\s*$)"
        },
        new()
        {
            Name = "XSS signatures",
            Description = "Script injection attempts in the request URL.",
            AttackType = AttackType.Xss, Severity = Severity.Medium, Kind = RuleKind.Signature,
            Field = RuleField.Url,
            Pattern = @"(?i)(<\s*script|%3c\s*script|javascript:|on(error|load|mouseover|focus)\s*=|<\s*img[^>]+src|alert\s*\(|document\.cookie)"
        },
        new()
        {
            Name = "Path traversal / LFI",
            Description = "Directory traversal and local file inclusion attempts.",
            AttackType = AttackType.PathTraversal, Severity = Severity.High, Kind = RuleKind.Signature,
            Field = RuleField.Url,
            Pattern = @"(?i)(\.\./|\.\.\\|%2e%2e(%2f|/|%5c)|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|php://filter|/proc/self/environ)"
        },
        new()
        {
            Name = "Known scanner user agents",
            Description = "Requests from well-known automated attack and scanning tools.",
            AttackType = AttackType.Scanner, Severity = Severity.Medium, Kind = RuleKind.Signature,
            Field = RuleField.UserAgent,
            Pattern = @"(?i)(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|ffuf|hydra|acunetix|nessus|openvas|zgrab|nuclei|wpscan)"
        }
    ];

    /// <summary>Every built-in rule: web, firewall and Windows event logs.</summary>
    public static IEnumerable<DetectionRule> AllDefaultRules() =>
        DefaultRules().Concat(DefaultFirewallRules()).Concat(DefaultWindowsRules());

    /// <summary>
    /// Adds the defaults that were never seeded before (name not in SeededRules) and whose name is not taken, records
    /// every default name as seeded and returns the names that were added. Safe to call at every start.
    /// </summary>
    public static async Task<List<string>> AddNewDefaultsAsync(AppDbContext db, IEnumerable<DetectionRule> defaults,
        CancellationToken ct = default)
    {
        var seeded = (await db.SeededRules.Select(s => s.Name).ToListAsync(ct)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var taken = (await db.DetectionRules.Select(r => r.Name).ToListAsync(ct)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var added = new List<string>();
        foreach (var rule in defaults)
        {
            if (!seeded.Add(rule.Name))
                continue;
            if (taken.Add(rule.Name))
            {
                rule.Origin ??= RuleOrigins.Builtin;
                db.DetectionRules.Add(rule);
                added.Add(rule.Name);
            }
            db.SeededRules.Add(new SeededRule { Name = rule.Name });
        }
        if (db.ChangeTracker.HasChanges())
            await db.SaveChangesAsync(ct);
        return added;
    }

    /// <summary>The default firewall rules whose name is not taken yet (names compare case-insensitively).</summary>
    public static List<DetectionRule> FirewallRulesToSeed(IEnumerable<string> existingNames) =>
        RulesToSeed(DefaultFirewallRules(), existingNames);

    /// <summary>
    /// The rules whose name is not taken yet: names are unique over both kinds of logs, so seeding a name an admin
    /// already uses (e.g. a web rule turned into a firewall rule) would make the application fail to start.
    /// </summary>
    public static List<DetectionRule> RulesToSeed(IEnumerable<DetectionRule> defaults, IEnumerable<string> existingNames)
    {
        var names = existingNames.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return defaults.Where(r => !names.Contains(r.Name)).ToList();
    }

    /// <summary>
    /// Replaces rules that are exactly an older version of a default rule (every setting and the description) by the
    /// current default and returns their names. Ids, alerts, IsEnabled and CreatedAt are kept.
    /// </summary>
    public static List<string> UpgradeUntouchedDefaults(IEnumerable<DetectionRule> existing)
    {
        var old = SupersededFirewallRules().Concat(SupersededWebRules()).ToList();
        var current = DefaultFirewallRules().Concat(DefaultRules()).ToDictionary(r => r.Name, StringComparer.Ordinal);
        var upgraded = new List<string>();
        foreach (var rule in existing)
        {
            if (!old.Any(o => SameSettings(o, rule)) || !current.TryGetValue(rule.Name, out var now) || SameSettings(now, rule))
                continue;
            rule.Description = now.Description;
            rule.AttackType = now.AttackType;
            rule.Severity = now.Severity;
            rule.Kind = now.Kind;
            rule.Field = now.Field;
            rule.Pattern = now.Pattern;
            rule.Threshold = now.Threshold;
            rule.WindowSeconds = now.WindowSeconds;
            rule.ActionFilter = now.ActionFilter;
            rule.PortFilter = now.PortFilter;
            upgraded.Add(rule.Name);
        }
        return upgraded;
    }

    private static bool SameSettings(DetectionRule a, DetectionRule b) =>
        a.Name == b.Name && a.Description == b.Description && a.AttackType == b.AttackType && a.Severity == b.Severity
        && a.Kind == b.Kind && a.Field == b.Field && a.Pattern == b.Pattern && a.Threshold == b.Threshold
        && a.WindowSeconds == b.WindowSeconds && a.MethodFilter == b.MethodFilter && a.PathPattern == b.PathPattern
        && a.StatusFilter == b.StatusFilter && a.AppliesTo == b.AppliesTo && a.ActionFilter == b.ActionFilter
        && a.PortFilter == b.PortFilter && a.ScoreThreshold == b.ScoreThreshold;

    /// <summary>Ports of remote-access and database services that are typical brute-force targets.</summary>
    public const string RemoteAccessPorts = "21,22,23,139,445,1433,3306,3389,5432,5900";

    /// <summary>Ports typical for backdoors, reverse shells, IRC botnets, Tor and crypto-mining pools.</summary>
    public const string BackdoorPorts = "1337,4444,5555,6666,6667,6697,9001,9050,12345,31337,3333,14444";

    /// <summary>
    /// The seven built-in firewall rules (seeded once, also used by the unit tests). The reasoning behind each
    /// threshold is in the description, which the rules page shows.
    /// </summary>
    public static IEnumerable<DetectionRule> DefaultFirewallRules() =>
    [
        new()
        {
            Name = "Port scan",
            Description = "One source tries 15 or more different destination ports of one host within 60 seconds, whether the " +
                          "firewall allowed or blocked them. A client uses a few ports of a server; nmap or masscan probe dozens " +
                          "to thousands per minute. Replies to earlier connections are not counted. Passive FTP, backup and " +
                          "Windows RPC servers with many dynamic ports and authorised vulnerability scanners can trigger it.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.PortScan, Severity = Severity.High,
            Kind = RuleKind.DistinctCount, Field = RuleField.DestinationPort,
            Threshold = 15, WindowSeconds = 60
        },
        new()
        {
            Name = "Network sweep",
            Description = "One source is blocked on 20 or more different destination hosts within 2 minutes (host discovery or " +
                          "worm-like spreading, e.g. probing port 445 across a subnet). Only blocked connections count: loading " +
                          "one web page, a DNS resolver, a mail server or a monitoring system reaches 20 hosts in seconds, but " +
                          "its connections are allowed. A sweep the firewall allows is therefore not detected by this rule.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.NetworkSweep, Severity = Severity.High,
            Kind = RuleKind.DistinctCount, Field = RuleField.DestinationIp, ActionFilter = "Deny,Drop,Reject",
            Threshold = 20, WindowSeconds = 120
        },
        new()
        {
            Name = "Brute force on remote-access services",
            Description = "20 or more connections from one source to remote-access or database ports (FTP, SSH, Telnet, SMB, " +
                          "MS SQL, MySQL, RDP, PostgreSQL, VNC) of one host within 5 minutes, allowed or blocked. Each password " +
                          "guess is usually a new connection; repeated log lines of one connection (same client port) count " +
                          "once. An application that opens a new database or file-server connection per request looks the same.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.BruteForce, Severity = Severity.High,
            Kind = RuleKind.Threshold, Field = RuleField.Message, PortFilter = RemoteAccessPorts,
            Threshold = 20, WindowSeconds = 300
        },
        new()
        {
            Name = "Flood of blocked connections",
            Description = "100 or more denied, dropped or rejected connections from one source within 60 seconds: flooding or " +
                          "persistent probing that the firewall stopped. A few blocked packets per minute are normal internet " +
                          "background noise, so the threshold is high.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.BlockedTraffic, Severity = Severity.Medium,
            Kind = RuleKind.Threshold, Field = RuleField.Message, ActionFilter = "Deny,Drop,Reject",
            Threshold = 100, WindowSeconds = 60
        },
        new()
        {
            Name = "Intrusion prevention / threat event",
            Description = "The firewall's own IPS, antivirus or botnet engine named a threat. These events are already the " +
                          "result of a vendor signature, so every one counts; all threat events of one source form one alert.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.Intrusion, Severity = Severity.High,
            Kind = RuleKind.Signature, Field = RuleField.ThreatName, Pattern = ".+"
        },
        new()
        {
            Name = "Connection to backdoor / C2 port",
            Description = "An inside host (private source address) connects, or tries to, to a port typical for backdoors and " +
                          "command-and-control: 4444 (Metasploit), 1337 and 31337 (Back Orifice), 12345 (NetBus), 5555, 6666-6667 " +
                          "and 6697 (IRC botnets), 9001 and 9050 (Tor), 3333 and 14444 (crypto-mining pools). One connection is " +
                          "enough. Internet hosts that probe these ports are not outbound traffic and do not count; inside hosts " +
                          "with public addresses are not covered. Some admin tools (Portainer, MinIO on 9001) use these ports too.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.SuspiciousOutbound, Severity = Severity.Medium,
            Kind = RuleKind.Threshold, Field = RuleField.Message, PortFilter = BackdoorPorts,
            Threshold = 1, WindowSeconds = 60
        },
        new()
        {
            Name = "Repeated failed logins on the firewall / VPN",
            Description = "5 or more refused VPN or administrator logins from one source within 5 minutes (password guessing " +
                          "against the firewall itself). A user who mistypes a password fails once or twice, not five times.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.AuthenticationFailure, Severity = Severity.High,
            Kind = RuleKind.Threshold, Field = RuleField.EventType, Pattern = "(?i)^auth$", ActionFilter = "Deny,Drop,Reject",
            Threshold = 5, WindowSeconds = 300
        }
    ];

    /// <summary>
    /// Default firewall rules as they were seeded on 2026-11-21 and changed since: only used to recognise untouched
    /// copies in existing databases (see <see cref="UpgradeUntouchedDefaults"/>). Do not edit.
    /// </summary>
    public static IEnumerable<DetectionRule> SupersededFirewallRules() =>
    [
        new()
        {
            Name = "Port scan",
            Description = "One source tries 15 or more different destination ports within 60 seconds, whether the firewall " +
                          "allowed or blocked them. Normal clients use a handful of ports (web, DNS, mail); tools like nmap " +
                          "or masscan probe dozens to thousands per minute, so 15 leaves a wide margin for normal traffic.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.PortScan, Severity = Severity.High,
            Kind = RuleKind.DistinctCount, Field = RuleField.DestinationPort,
            Threshold = 15, WindowSeconds = 60
        },
        new()
        {
            Name = "Network sweep",
            Description = "One source contacts 20 or more different destination hosts within 2 minutes (host discovery or " +
                          "worm-like spreading, e.g. ping sweeps or probing port 445 across a subnet). Busy servers such as " +
                          "proxies, DNS resolvers or NAT gateways legitimately talk to many hosts: review their alerts or raise the threshold.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.NetworkSweep, Severity = Severity.High,
            Kind = RuleKind.DistinctCount, Field = RuleField.DestinationIp,
            Threshold = 20, WindowSeconds = 120
        },
        new()
        {
            Name = "Brute force on remote-access services",
            Description = "20 or more connections from one source to remote-access or database ports (FTP, SSH, Telnet, SMB, " +
                          "MS SQL, MySQL, RDP, PostgreSQL, VNC) within 5 minutes. Each password guess is usually a new " +
                          "connection, while an administrator opens only a few sessions in that time. A sweep of one of " +
                          "these ports across many hosts triggers it as well (then the Network sweep alert explains it).",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.BruteForce, Severity = Severity.High,
            Kind = RuleKind.Threshold, Field = RuleField.Message, PortFilter = "21,22,23,139,445,1433,3306,3389,5432,5900",
            Threshold = 20, WindowSeconds = 300
        },
        new()
        {
            Name = "Connection to backdoor / C2 port",
            Description = "A connection to a port typical for backdoors and command-and-control: 4444 (Metasploit), 1337 and " +
                          "31337 (Back Orifice), 12345 (NetBus), 5555, 6666-6667 and 6697 (IRC botnets), 9001 and 9050 (Tor), " +
                          "3333 and 14444 (crypto-mining pools). Legitimate software rarely uses them, so one connection is enough.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.SuspiciousOutbound, Severity = Severity.Medium,
            Kind = RuleKind.Threshold, Field = RuleField.Message, PortFilter = "1337,4444,5555,6666,6667,6697,9001,9050,12345,31337,3333,14444",
            Threshold = 1, WindowSeconds = 60
        },
        new()
        {
            Name = "Repeated failed logins on the firewall / VPN",
            Description = "5 or more refused VPN or administrator logins from one source within 5 minutes (password guessing " +
                          "against the firewall itself). A user who mistypes a password fails once or twice, not five times.",
            AppliesTo = LogSource.Firewall, AttackType = AttackType.AuthenticationFailure, Severity = Severity.High,
            Kind = RuleKind.Threshold, Field = RuleField.EventType, Pattern = "(?i)^auth$", ActionFilter = "Deny,Reject",
            Threshold = 5, WindowSeconds = 300
        }
    ];
}
