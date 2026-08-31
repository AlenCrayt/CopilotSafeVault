using System.Net;
using NUnit.Framework;

[TestFixture]
public class SafeVaultSecurityTests
{
    [Test]
    public void RejectsSqlInjectionPayloadInUsername()
    {
        var validator = new InputValidator();

        var errors = validator.ValidateCredentials("admin' OR 1=1 --", "user@example.com", "StrongPassword123");

        Assert.That(errors, Has.Some.Contains("Unsafe input detected. Use only approved characters."));
    }

    [Test]
    public void SecureLookupQueryRejectsInjectedUsername()
    {
        var db = new SecureVaultDb();
        var injectedValue = "admin' OR 1=1 --";

        var user = db.GetUserByUsernameAsync(injectedValue).GetAwaiter().GetResult();

        Assert.That(user, Is.Null);
    }

    [Test]
    public void EncodesScriptTagsBeforeRendering()
    {
        var raw = "<script>alert('xss')</script>";
        var safe = WebUtility.HtmlEncode(raw);

        Assert.That(safe, Does.Contain("&lt;script&gt;"));
        Assert.That(safe, Does.Not.Contain("<script>"));
    }

    [Test]
    public void SanitizesScriptPayloadInUsername()
    {
        var validator = new InputValidator();

        var sanitized = validator.SanitizeUsername("<script>alert('xss')</script>");

        Assert.That(sanitized, Does.Not.Contain("<"));
        Assert.That(sanitized, Does.Not.Contain("script"));
    }

    [Test]
    public void AcceptsSafeUserCredentials()
    {
        var validator = new InputValidator();

        var errors = validator.ValidateCredentials("alice.smith", "alice@example.com", "StrongPassword123");

        Assert.That(errors, Is.Empty);
    }

    [Test]
    public async Task InvalidLoginAttemptFails()
    {
        var db = new SecureVaultDb();
        await db.InitializeAsync();
        await db.CreateUserAsync(new UserRecord
        {
            Username = "alice",
            Email = "alice@example.com",
            PasswordHash = PasswordHasher.Hash("StrongPassword123"),
            Role = UserRole.User.ToString()
        });

        var auth = new AuthService(db);
        var session = await auth.LoginAsync("alice", "WrongPassword123");

        Assert.That(session, Is.Null);
    }

    [Test]
    public async Task ValidAdminLoginSucceedsAndHasAdminRole()
    {
        var db = new SecureVaultDb();
        await db.InitializeAsync();
        await db.CreateUserAsync(new UserRecord
        {
            Username = "admin",
            Email = "admin@example.com",
            PasswordHash = PasswordHasher.Hash("AdminPassword123"),
            Role = UserRole.Admin.ToString()
        });

        var auth = new AuthService(db);
        var session = await auth.LoginAsync("admin", "AdminPassword123");

        Assert.That(session, Is.Not.Null);
        Assert.That(session!.Role, Is.EqualTo(UserRole.Admin.ToString()));
    }

    [Test]
    public void RegularUserCannotAccessAdminArea()
    {
        var canAccess = RoleAuthorization.CanAccess(UserRole.User.ToString(), UserRole.Admin.ToString());

        Assert.That(canAccess, Is.False);
    }

    [Test]
    public void AdminCanAccessAdminArea()
    {
        var canAccess = RoleAuthorization.CanAccess(UserRole.Admin.ToString(), UserRole.Admin.ToString());

        Assert.That(canAccess, Is.True);
    }
}