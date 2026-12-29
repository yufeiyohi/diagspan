using Microsoft.AspNetCore.Identity;

namespace DiagSpan.Central.Security;

public static class LocalAdminPasswordHasher
{
    private const string HasherUserContext = "diagspan-central-local-admin";
    private const int MaxPasswordLength = 1024;

    public static string HashPassword(string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        if (password.Length > MaxPasswordLength)
        {
            throw new ArgumentException("Password exceeds maximum allowed length.", nameof(password));
        }

        var hasher = new PasswordHasher<string>();
        return hasher.HashPassword(HasherUserContext, password);
    }

    public static bool VerifyPassword(string? passwordHash, string? providedPassword)
    {
        if (string.IsNullOrWhiteSpace(passwordHash)
            || string.IsNullOrEmpty(providedPassword)
            || providedPassword.Length > MaxPasswordLength)
        {
            return false;
        }

        try
        {
            var hasher = new PasswordHasher<string>();
            var result = hasher.VerifyHashedPassword(HasherUserContext, passwordHash.Trim(), providedPassword);
            return result is PasswordVerificationResult.Success or PasswordVerificationResult.SuccessRehashNeeded;
        }
        catch (FormatException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}

public static class PasswordHashCli
{
    public static int Run(TextReader input, TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        var line = input.ReadLine();
        if (string.IsNullOrEmpty(line))
        {
            error.WriteLine("Password input via stdin is required.");
            return 1;
        }

        var password = line.TrimEnd('\r', '\n');
        if (string.IsNullOrWhiteSpace(password))
        {
            error.WriteLine("Password must not be empty or whitespace.");
            return 1;
        }

        try
        {
            var hash = LocalAdminPasswordHasher.HashPassword(password);
            output.WriteLine(hash);
            return 0;
        }
        catch (ArgumentException)
        {
            error.WriteLine("Password input is invalid.");
            return 1;
        }
    }
}
