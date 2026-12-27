using Auth.Application.Abstractions;
using Auth.Domain.Entities;
using Auth.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Auth.Infrastructure.Persistence;

public static class AuthDbSeeder
{
    public static async Task SeedAsync(AuthDbContext db, IPasswordService passwords)
    {
        await db.Database.EnsureCreatedAsync();
        if (await db.UsersSet.AnyAsync()) return;

        var accounts = new[]
        {
            ("intern@mizanguard.local", "Demo@12345", "کارآموز فنی", "Engineering",
                new[] { "Employee" }, new[] { "AllEmployees" }),
            ("hr@mizanguard.local", "Demo@12345", "کارشناس منابع انسانی", "Human Resources",
                new[] { "Employee", "HRSpecialist" }, new[] { "AllEmployees", "HR" }),
            ("finance@mizanguard.local", "Demo@12345", "مدیر مالی و اجرایی", "Finance",
                new[] { "Employee", "FinanceManager" }, new[] { "AllEmployees", "Finance", "Executive" }),
            ("admin@mizanguard.local", "Admin@12345", "ادمین امنیت (SecOps)", "Security Operations",
                new[] { "Admin", "SecOps" }, new[] { "AllEmployees", "HR", "Finance", "Executive", "SecOps" }),
        };

        foreach (var (email, password, displayName, dept, roles, groups) in accounts)
        {
            var user = new User
            {
                Email = email,
                DisplayName = displayName,
                Department = dept,
                UserRoles = roles.Select(r => new UserRole { RoleName = r }).ToList(),
                UserGroups = groups.Select(g => new UserGroup { GroupName = g }).ToList(),
            };
            user.PasswordHash = passwords.HashPassword(user, password);
            db.UsersSet.Add(user);
        }

        await db.SaveChangesAsync();
    }
}
