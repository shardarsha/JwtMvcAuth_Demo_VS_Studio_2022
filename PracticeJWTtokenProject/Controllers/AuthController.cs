using JwtMvcAuthDemo.Data;
using JwtMvcAuthDemo.Model;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace JwtMvcAuthDemo.Controllers
{
    public class AuthController : Controller
    {
        private readonly AppDbContext _context;
        private readonly IConfiguration _config;

        public AuthController(AppDbContext context, IConfiguration config)
        {
            _context = context;
            _config = config;
        }

        // ✅ Register API
        [HttpPost("/register")]
        public IActionResult Register(string username, string password)
        {
            if (!IsStrongPassword(password))
            {
                return BadRequest("Password must be at least 8 chars, include uppercase, lowercase, number, and special character.");
            }

            var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();

            var user = new User
            {
                Username = username,
                Password = hasher.HashPassword(null, password) // 🔒 store hashed password
            };

            _context.Users.Add(user);
            _context.SaveChanges();
            return Ok("User registered successfully");
        }

        // 🔹 Helper method here
        private bool IsStrongPassword(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
                return false;

            var hasUpper = password.Any(char.IsUpper);
            var hasLower = password.Any(char.IsLower);
            var hasDigit = password.Any(char.IsDigit);
            var hasSpecial = password.Any(ch => !char.IsLetterOrDigit(ch));

            return password.Length >= 8 && hasUpper && hasLower && hasDigit && hasSpecial;
        }


        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] User loginUser)
        {
            var user = await _context.Users
                .FirstOrDefaultAsync(u => u.Username == loginUser.Username);

            if (user == null)
                return Unauthorized("Invalid credentials");

            var hasher = new Microsoft.AspNetCore.Identity.PasswordHasher<User>();
            var result = hasher.VerifyHashedPassword(null, user.Password, loginUser.Password);

            if (result == Microsoft.AspNetCore.Identity.PasswordVerificationResult.Failed)
                return Unauthorized("Invalid credentials");

            // ✅ Create JWT Token as before
            var claims = new[]
            {
        new Claim(ClaimTypes.Name, user.Username),
        new Claim(ClaimTypes.NameIdentifier, user.Id.ToString())
    };

            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_config["Jwt:Key"]));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var token = new JwtSecurityToken(
                issuer: _config["Jwt:Issuer"],
                audience: _config["Jwt:Audience"],
                claims: claims,
                expires: DateTime.Now.AddHours(1),
                signingCredentials: creds
            );

            return Ok(new
            {
                token = new JwtSecurityTokenHandler().WriteToken(token)
            });
        }


        [HttpGet("/secure-data")]
        [Microsoft.AspNetCore.Authorization.Authorize]
        public IActionResult SecureData()
        {
            return Ok($"Hello {User.Identity.Name}, you accessed protected data!");
        }
    }
}
