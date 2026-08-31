using System.Collections.Concurrent;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddSingleton<SecureVaultDb>();

var app = builder.Build();

await app.Services.GetRequiredService<SecureVaultDb>().InitializeAsync();

const string homePage = @"<!DOCTYPE html>
<html lang=""en"">
<head>
  <meta charset=""utf-8"" />
  <title>SafeVault</title>
  <style>
    body { font-family: Arial, sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }
    .card { max-width: 420px; margin: 0 auto; background: #111827; border: 1px solid #334155; border-radius: 12px; padding: 2rem; }
    label { display: block; margin-top: 1rem; font-weight: 600; }
    input { width: 100%; box-sizing: border-box; padding: 0.7rem; border-radius: 8px; border: 1px solid #475569; background: #020817; color: #f8fafc; margin-top: 0.35rem; }
    button { margin-top: 1.5rem; width: 100%; padding: 0.8rem; border: none; border-radius: 8px; background: #22c55e; color: black; font-weight: 700; cursor: pointer; }
    .error { color: #fca5a5; margin-top: 1rem; }
  </style>
</head>
<body>
  <div class=""card"">
    <h1>SafeVault</h1>
    <p>Secure credential and finance vault.</p>
    <form action=""/submit"" method=""post"">
      <label for=""username""><strong>Username</strong></label>
      <input id=""username"" name=""username"" type=""text"" maxlength=""30"" placeholder=""user.name_01"" required />

      <label for=""email""><strong>Email</strong></label>
      <input id=""email"" name=""email"" type=""email"" maxlength=""200"" placeholder=""user@example.com"" required />

      <label for=""password""><strong>Password</strong></label>
      <input id=""password"" name=""password"" type=""password"" maxlength=""128"" placeholder=""StrongPassword123"" required />

      <button type=""submit"">Create secure entry</button>
    </form>
  </div>
</body>
</html>";

const string successPage = @"<!DOCTYPE html>
<html lang=""en"">
<head><meta charset=""utf-8"" /><title>SafeVault - Success</title></head>
<body>
  <h1>SafeVault</h1>
  <p>Your sensitive record was stored using a parameterized database query.</p>
  <a href=""/records"">View secure records</a>
</body>
</html>";

app.MapGet("/", () => Results.Content(homePage, "text/html"));

app.MapPost("/submit", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var username = form["username"].ToString();
    var email = form["email"].ToString();
    var password = form["password"].ToString();

    var validator = new InputValidator();
    var errors = validator.ValidateCredentials(username, email, password);

    if (errors.Count > 0)
    {
        return Results.BadRequest(new { errors });
    }

    var db = context.RequestServices.GetRequiredService<SecureVaultDb>();
    await db.CreateUserAsync(new UserRecord
    {
        Username = validator.SanitizeUsername(username),
        Email = validator.SanitizeEmail(email),
        PasswordHash = PasswordHasher.Hash(password),
        Role = UserRole.User.ToString()
    });

    return Results.Redirect("/success");
});

app.MapPost("/login", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var username = form["username"].ToString();
    var password = form["password"].ToString();

    var authService = new AuthService(context.RequestServices.GetRequiredService<SecureVaultDb>());
    var session = await authService.LoginAsync(username, password);

    if (session is null)
    {
        return Results.BadRequest(new { error = "Invalid username or password." });
    }

    context.Response.Cookies.Append("safevault_session", session.SessionId, new CookieOptions
    {
        HttpOnly = true,
        SameSite = SameSiteMode.Strict,
        Secure = true,
        IsEssential = true
    });

    return Results.Ok(new
    {
        message = $"Welcome, {session.Username}.",
        role = session.Role
    });
});

app.MapGet("/dashboard", (HttpContext context) =>
{
    var session = SessionStore.GetSession(context);
    if (session is null)
    {
        return Results.Unauthorized();
    }

    return Results.Ok(new { message = $"User dashboard for {session.Username}", role = session.Role });
});

app.MapGet("/admin", (HttpContext context) =>
{
    var session = SessionStore.GetSession(context);
    if (session is null)
    {
        return Results.Unauthorized();
    }

    if (!RoleAuthorization.CanAccess(session.Role, UserRole.Admin.ToString()))
    {
        return Results.Forbid();
    }

    return Results.Ok(new { message = $"Admin dashboard for {session.Username}", role = session.Role });
});

app.MapGet("/success", () => Results.Content(successPage, "text/html"));

app.MapGet("/records", async () =>
{
    var records = await app.Services.GetRequiredService<SecureVaultDb>().GetAllAsync();
    var safeRows = records.Select(r => new
    {
        id = r.Id,
        username = WebUtility.HtmlEncode(r.Username),
        email = WebUtility.HtmlEncode(r.Email),
        createdAt = r.CreatedAt,
        role = r.Role
    });

    return Results.Json(safeRows);
});

app.Run();

public enum UserRole
{
    User,
    Admin
}

public sealed class AuthSession
{
    public string SessionId { get; set; } = Guid.NewGuid().ToString("N");
    public string Username { get; set; } = string.Empty;
    public string Role { get; set; } = UserRole.User.ToString();
}

public static class SessionStore
{
    private static readonly ConcurrentDictionary<string, AuthSession> Sessions = new();

    public static void AddSession(AuthSession session)
    {
        Sessions[session.SessionId] = session;
    }

    public static AuthSession? GetSession(HttpContext context)
    {
        if (!context.Request.Cookies.TryGetValue("safevault_session", out var sessionId) || string.IsNullOrWhiteSpace(sessionId))
        {
            return null;
        }

        return Sessions.TryGetValue(sessionId, out var session) ? session : null;
    }
}

public sealed class AuthService
{
    private readonly SecureVaultDb _db;

    public AuthService(SecureVaultDb db)
    {
        _db = db;
    }

    public async Task<AuthSession?> LoginAsync(string? username, string? password)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            return null;
        }

        var validator = new InputValidator();
        if (!validator.IsValidUsername(username) || validator.ContainsDangerousInput(username) || validator.ContainsDangerousInput(password))
        {
            return null;
        }

        var user = await _db.GetUserByUsernameAsync(username.Trim());
        if (user is null)
        {
            return null;
        }

        if (!BCrypt.Net.BCrypt.Verify(password, user.PasswordHash))
        {
            return null;
        }

        var session = new AuthSession
        {
            Username = user.Username,
            Role = user.Role
        };

        SessionStore.AddSession(session);
        return session;
    }
}

public static class RoleAuthorization
{
    public static bool CanAccess(string userRole, string requiredRole)
    {
        if (string.IsNullOrWhiteSpace(userRole) || string.IsNullOrWhiteSpace(requiredRole))
        {
            return false;
        }

        if (string.Equals(userRole, requiredRole, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return string.Equals(userRole, UserRole.Admin.ToString(), StringComparison.OrdinalIgnoreCase);
    }
}

public sealed class UserRecord
{
    public int Id { get; set; }
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = UserRole.User.ToString();
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

public sealed class SecureVaultDb
{
    private const string DatabaseName = "safevault.db";
    private readonly string _connectionString = $"Data Source={DatabaseName}";

    public async Task InitializeAsync()
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        await using var command = connection.CreateCommand();
        command.CommandText = @"
            CREATE TABLE IF NOT EXISTS vault_users (
                Id INTEGER PRIMARY KEY AUTOINCREMENT,
                Username TEXT NOT NULL,
                Email TEXT NOT NULL,
                PasswordHash TEXT NOT NULL,
                Role TEXT NOT NULL DEFAULT 'User',
                CreatedAt TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );";

        await command.ExecuteNonQueryAsync();
    }

    public async Task CreateUserAsync(UserRecord user)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        await using var command = connection.CreateCommand();
        command.CommandText = @"
            INSERT INTO vault_users (Username, Email, PasswordHash, Role, CreatedAt)
            VALUES (@Username, @Email, @PasswordHash, @Role, @CreatedAt);";

        command.Parameters.AddWithValue("@Username", user.Username);
        command.Parameters.AddWithValue("@Email", user.Email);
        command.Parameters.AddWithValue("@PasswordHash", user.PasswordHash);
        command.Parameters.AddWithValue("@Role", string.IsNullOrWhiteSpace(user.Role) ? UserRole.User.ToString() : user.Role);
        command.Parameters.AddWithValue("@CreatedAt", user.CreatedAt.ToString("O"));

        await command.ExecuteNonQueryAsync();
    }

    public async Task<List<UserRecord>> GetAllAsync()
    {
        var records = new List<UserRecord>();

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Username, Email, PasswordHash, Role, CreatedAt FROM vault_users ORDER BY Id DESC;";

        await using var reader = await command.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            records.Add(new UserRecord
            {
                Id = reader.GetInt32(0),
                Username = reader.GetString(1),
                Email = reader.GetString(2),
                PasswordHash = reader.GetString(3),
                Role = reader.GetString(4),
                CreatedAt = DateTime.Parse(reader.GetString(5))
            });
        }

        return records;
    }

    public async Task<UserRecord?> GetUserByUsernameAsync(string username)
    {
        var validator = new InputValidator();
        if (!validator.IsValidUsername(username) || validator.ContainsDangerousInput(username))
        {
            return null;
        }

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync();

        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT Id, Username, Email, PasswordHash, Role, CreatedAt FROM vault_users WHERE Username = @Username LIMIT 1;";
        command.Parameters.AddWithValue("@Username", username.Trim());

        await using var reader = await command.ExecuteReaderAsync();
        if (!await reader.ReadAsync())
        {
            return null;
        }

        return new UserRecord
        {
            Id = reader.GetInt32(0),
            Username = reader.GetString(1),
            Email = reader.GetString(2),
            PasswordHash = reader.GetString(3),
            Role = reader.GetString(4),
            CreatedAt = DateTime.Parse(reader.GetString(5))
        };
    }
}

public static class PasswordHasher
{
    public static string Hash(string value)
    {
        return BCrypt.Net.BCrypt.HashPassword(value, 12);
    }
}

public sealed class InputValidator
{
    private static readonly Regex UsernamePattern = new(@"^[a-zA-Z0-9._-]{3,30}$", RegexOptions.Compiled);
    private static readonly Regex PasswordPattern = new(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,128}$", RegexOptions.Compiled);
    private static readonly Regex DangerousPattern = new(@"(?i)(?:\b(?:select|insert|update|delete|drop|alter|union|or|and)\b|[';\-\-])", RegexOptions.Compiled);

    public List<string> ValidateCredentials(string? username, string? email, string? password)
    {
        var failures = new List<string>();

        if (string.IsNullOrWhiteSpace(username) || !IsValidUsername(username))
        {
            failures.Add("Username must be 3-30 characters using letters, numbers, dots, underscores or hyphens.");
        }

        if (string.IsNullOrWhiteSpace(email) || !IsValidEmail(email))
        {
            failures.Add("Email is invalid.");
        }

        if (string.IsNullOrWhiteSpace(password) || !PasswordPattern.IsMatch(password))
        {
            failures.Add("Password must be 8-128 characters and include uppercase, lowercase and a number.");
        }

        if (ContainsDangerousInput(username) || ContainsDangerousInput(email) || ContainsDangerousInput(password))
        {
            failures.Add("Unsafe input detected. Use only approved characters.");
        }

        return failures;
    }

    public bool IsValidUsername(string? value)
    {
        return !string.IsNullOrWhiteSpace(value) && UsernamePattern.IsMatch(value.Trim());
    }

    public string SanitizeUsername(string value)
    {
        var cleaned = value ?? string.Empty;
        cleaned = Regex.Replace(cleaned, @"(?i)<\s*/?\s*script\b.*?>|javascript:|on\w+\s*=|alert\s*\(|xss", string.Empty, RegexOptions.IgnoreCase);
        cleaned = Regex.Replace(cleaned, @"[^a-zA-Z0-9._-]", string.Empty);
        cleaned = cleaned.Trim();

        return UsernamePattern.IsMatch(cleaned) ? cleaned : string.Empty;
    }

    public string SanitizeEmail(string value) => value.Trim();

    public bool ContainsDangerousInput(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        return DangerousPattern.IsMatch(value) || Regex.IsMatch(value, @"(?i)<\s*/?\s*script\b|javascript:|on\w+\s*=|alert\s*\(|xss");
    }

    private static bool IsValidEmail(string value)
    {
        try
        {
            var address = new MailAddress(value.Trim());
            return address.Address == value.Trim();
        }
        catch
        {
            return false;
        }
    }
}
