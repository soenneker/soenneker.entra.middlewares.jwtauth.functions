using System.Diagnostics.CodeAnalysis;
using System.Collections.Generic;
using System.Globalization;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Middleware;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Soenneker.Entra.Middlewares.JwtAuth.Functions.Abstract;
using Soenneker.Extensions.Configuration;
using Soenneker.Extensions.HttpRequestDatas;
using Soenneker.Extensions.String;
using Soenneker.Extensions.Task;
using Soenneker.Extensions.ValueTask;
using System;
using System.Collections.Concurrent;
using System.IdentityModel.Tokens.Jwt;
using System.Linq;
using System.Reflection;
using System.Security.Claims;
using System.Threading.Tasks;
using Soenneker.Functions.Attributes.AllowAnonymous;
using HttpRequestData = Microsoft.Azure.Functions.Worker.Http.HttpRequestData;

namespace Soenneker.Entra.Middlewares.JwtAuth.Functions;

/// <inheritdoc cref="IJwtAuthMiddleware" />
public sealed class JwtAuthMiddleware : IJwtAuthMiddleware
{
    private static readonly Action<ILogger, string, string, Exception?> _logSuccess =
        LoggerMessage.Define<string, string>(LogLevel.Information, default, "JWT authentication successful - Function: {Function}, Method: {Method}",
            new LogDefineOptions { SkipEnabledCheck = true });

    private static readonly Action<ILogger, string, Exception?> _logAnonymous =
        LoggerMessage.Define<string>(LogLevel.Debug, default, "JWT middleware bypassed via [AllowAnonymousFunction] for: {Name}", new LogDefineOptions { SkipEnabledCheck = true });
    private static readonly Action<ILogger, string, string, Exception?> _logMissing =
        LoggerMessage.Define<string, string>(LogLevel.Warning, default, "Missing Bearer token - Function: {Function}, Method: {Method}");
    private static readonly Action<ILogger, int, Exception?> _logLength =
        LoggerMessage.Define<int>(LogLevel.Debug, default, "Bearer token found, length: {TokenLength}", new LogDefineOptions { SkipEnabledCheck = true });
    private static readonly Action<ILogger, string, Exception?> _logKeyId =
        LoggerMessage.Define<string>(LogLevel.Debug, default, "JWT contains Key ID: {Kid}", new LogDefineOptions { SkipEnabledCheck = true });
    private static readonly Action<ILogger, string, Exception?> _logMatched =
        LoggerMessage.Define<string>(LogLevel.Debug, default, "Found matching signing key for Kid: {Kid}", new LogDefineOptions { SkipEnabledCheck = true });
    private static readonly Action<ILogger, string, Exception?> _logUnmatched =
        LoggerMessage.Define<string>(LogLevel.Debug, default, "No matching signing key found for Kid: {Kid}, using all available keys", new LogDefineOptions { SkipEnabledCheck = true });
    private static readonly Action<ILogger, string, string, string, Exception?> _logInvalidCaller =
        LoggerMessage.Define<string, string, string>(LogLevel.Warning, default, "Invalid caller (azp/appid) - Expected: {Expected}, Found azp: {Azp}, Found appid: {Appid}");
    private static readonly Action<ILogger, string, string, Exception?> _logFailed =
        LoggerMessage.Define<string, string>(LogLevel.Error, default, "JWT validation failed - Function: {Function}, Method: {Method}");

    private readonly JwtSecurityTokenHandler _handler = new() { MapInboundClaims = false };
    private readonly ConfigurationManager<OpenIdConnectConfiguration> _cfgMgr;
    private readonly TokenValidationParameters _baseParams;

    private readonly Func<FunctionContext, bool> _isAnonymous;

    private readonly ILogger<JwtAuthMiddleware> _logger;
    private readonly string _expectedAzpOrAppId;
    private readonly bool _enableVerboseLogging;

    private static readonly ConcurrentDictionary<string, bool> _allowAnonCache = new(StringComparer.Ordinal);

    [RequiresUnreferencedCode("Function attributes are discovered by runtime entry-point name. Supply explicit anonymous entry points when trimming.")]
    public JwtAuthMiddleware(IConfiguration config, ILogger<JwtAuthMiddleware> logger)
        : this(config, logger, HasAllowAnonymousAttribute)
    {
    }

    public JwtAuthMiddleware(IConfiguration config, ILogger<JwtAuthMiddleware> logger, IReadOnlySet<string> anonymousEntryPoints)
        : this(config, logger, CreateAnonymousPredicate(anonymousEntryPoints))
    {
    }

    private static Func<FunctionContext, bool> CreateAnonymousPredicate(IReadOnlySet<string> entryPoints)
    {
        ArgumentNullException.ThrowIfNull(entryPoints);
        var snapshot = new HashSet<string>(entryPoints, StringComparer.Ordinal);
        return context => snapshot.Contains(context.FunctionDefinition.EntryPoint);
    }

    private JwtAuthMiddleware(IConfiguration config, ILogger<JwtAuthMiddleware> logger, Func<FunctionContext, bool> isAnonymous)
    {
        _isAnonymous = isAnonymous;
        _logger = logger;

        // Default to the official Entra Extensions caller app id unless overridden:
        // https://learn.microsoft.com/azure/active-directory/external-identities/custom-authentication-extension-secure-rest-api
        _expectedAzpOrAppId = config["Jwt:ExpectedAzpOrAppId"] ?? "99045fe1-7639-4a75-9d4a-577b6ca3810f";

        // Enable verbose logging flag - defaults to false for performance
        _enableVerboseLogging = bool.Parse(config["Jwt:EnableVerboseLogging"] ?? "false");

        if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
        {
            _logger.LogDebug("JWT Auth Middleware initialized with expected Azp/AppId: {ExpectedAzpOrAppId}", _expectedAzpOrAppId);
        }

        string meta = config.GetStringStrict("Jwt:MetadataAddress");

        if (!Uri.TryCreate(meta, UriKind.Absolute, out Uri? metadataUri) || metadataUri.Scheme != Uri.UriSchemeHttps)
            throw new InvalidOperationException("Jwt:MetadataAddress must be an absolute HTTPS URL.");

        string[] issuers = config.GetSection("Jwt:ValidIssuers").GetChildren().Select(section => section.Value ?? throw new InvalidOperationException("JWT list values must not be null.")).ToArray();
        string[] audiences = config.GetSection("Jwt:ValidAudiences").GetChildren().Select(section => section.Value ?? throw new InvalidOperationException("JWT list values must not be null.")).ToArray();
        IConfigurationSection algorithmSection = config.GetSection("Jwt:ValidAlgorithms");
        string[] algorithms = algorithmSection.GetChildren().Select(section => section.Value ?? throw new InvalidOperationException("JWT list values must not be null.")).ToArray();

        if (algorithms.Length == 0 && algorithmSection.Value is null)
            algorithms = [SecurityAlgorithms.RsaSha256];

        if (issuers.Length == 0)
            throw new InvalidOperationException("Jwt:ValidIssuers must contain at least one issuer.");

        if (audiences.Length == 0)
            throw new InvalidOperationException("Jwt:ValidAudiences must contain at least one audience.");

        if (algorithms.Length == 0)
            throw new InvalidOperationException("Jwt:ValidAlgorithms must contain at least one signing algorithm.");

        TimeSpan skew = TimeSpan.FromSeconds(int.Parse(config["Jwt:ClockSkewSeconds"] ?? config["ClockSkewSeconds"] ?? "120", CultureInfo.InvariantCulture));

        if (_logger.IsEnabled(LogLevel.Information))
        {
            _logger.LogInformation(
                "Initializing JWT configuration - Metadata: {MetadataAddress}, Issuers: {IssuerCount}, Audiences: {AudienceCount}, ClockSkew: {ClockSkew}s",
                meta, issuers.Length, audiences.Length, skew.TotalSeconds);
        }

        var retriever = new HttpDocumentRetriever { RequireHttps = true };

        _cfgMgr = new ConfigurationManager<OpenIdConnectConfiguration>(meta, new OpenIdConnectConfigurationRetriever(), retriever);

        _baseParams = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            ValidateIssuer = true,
            ValidIssuers = issuers,
            ValidateAudience = true,
            ValidAudiences = audiences,
            ValidateLifetime = true,
            ClockSkew = skew,
            ValidAlgorithms = algorithms
        };

        if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
        {
            _logger.LogDebug("JWT configuration initialized successfully");
        }
    }

    public async Task Invoke(FunctionContext ctx, FunctionExecutionDelegate next)
    {
        HttpRequestData? req = await ctx.GetHttpRequestDataAsync()
                                        .NoSync();

        if (req is null)
        {
            if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                _logger.LogDebug("Non-HTTP trigger detected, skipping JWT validation");

            await next(ctx)
                .NoSync();
            return;
        }

        if (_isAnonymous(ctx))
        {
            if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                _logAnonymous(_logger, ctx.FunctionDefinition.Name, null);

            await next(ctx)
                .NoSync();
            return;
        }

        if (!req.TryGetBearer(out ReadOnlySpan<char> tokenSpan, out _))
        {
            _logMissing(_logger, ctx.FunctionDefinition.Name, req.Method, null);
            await req.WriteUnauthorized("Missing Bearer token")
                     .NoSync();
            return;
        }

        var jwt = tokenSpan.ToString();

        if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
        {
            _logLength(_logger, jwt.Length, null);
        }

        try
        {
            if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
            {
                _logger.LogDebug("Retrieving OpenID Connect configuration");
            }

            OpenIdConnectConfiguration cfg = await _cfgMgr.GetConfigurationAsync(ctx.CancellationToken)
                                                           .NoSync();

            TokenValidationParameters tvp = _baseParams.Clone();

            string? kid = TryReadKid(jwt);
            if (kid.HasContent())
            {
                if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                {
                    _logKeyId(_logger, kid, null);
                }

                SecurityKey? match = null;
                foreach (SecurityKey key in cfg.SigningKeys)
                {
                    if (string.Equals(key.KeyId, kid, StringComparison.Ordinal))
                    {
                        match = key;
                        break;
                    }
                }

                tvp.IssuerSigningKeys = match is not null ? [match] : cfg.SigningKeys;

                if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                {
                    if (match is not null)
                    {
                        _logMatched(_logger, kid, null);
                    }
                    else
                    {
                        _logUnmatched(_logger, kid, null);
                    }
                }
            }
            else
            {
                if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug("JWT does not contain Key ID, using all available signing keys");
                }

                tvp.IssuerSigningKeys = cfg.SigningKeys;
            }

            ClaimsPrincipal principal;

            try
            {
                if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug("Validating JWT token");
                }

                principal = _handler.ValidateToken(jwt, tvp, out _);

                if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug("JWT token validation successful");
                }
            }
            catch (SecurityTokenSignatureKeyNotFoundException)
            {
                _logger.LogWarning("Security token signature key not found, refreshing configuration and retrying");
                _cfgMgr.RequestRefresh();
                cfg = await _cfgMgr.GetConfigurationAsync(ctx.CancellationToken)
                                   .NoSync();
                tvp = _baseParams.Clone();
                tvp.IssuerSigningKeys = cfg.SigningKeys;
                principal = _handler.ValidateToken(jwt, tvp, out _);

                if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.LogDebug("JWT token validation successful after configuration refresh");
                }
            }

            // ***** Entra External ID hard requirement *****
            // For v2 tokens expect azp; for v1 tokens expect appid. One of them MUST equal the known caller app id.
            if (!AzpOrAppIdValid(principal, _expectedAzpOrAppId))
            {
                string? azp = principal.FindFirst("azp")
                                       ?.Value;
                string? appid = principal.FindFirst("appid")
                                         ?.Value;

                _logInvalidCaller(_logger, _expectedAzpOrAppId, azp ?? "null", appid ?? "null", null);

                await req.WriteUnauthorized("Invalid caller (azp/appid)")
                         .NoSync();
                return;
            }

            if (_enableVerboseLogging && _logger.IsEnabled(LogLevel.Debug))
            {
                _logger.LogDebug("Azp/AppId validation successful");
            }

            // Optional: stash the principal for downstream functions
            ctx.Items["User"] = principal;

            if (_logger.IsEnabled(LogLevel.Information))
                _logSuccess(_logger, ctx.FunctionDefinition.Name, req.Method, null);

            await next(ctx)
                .NoSync();
        }
        catch (OperationCanceledException) when (ctx.CancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logFailed(_logger, ctx.FunctionDefinition.Name, req.Method, ex);
            await req.WriteUnauthorized("Unauthorized")
                     .NoSync();
        }
    }

    private static bool AzpOrAppIdValid(ClaimsPrincipal principal, string expected)
    {
        // No allocations beyond two FindFirst string comparisons.
        string? azp = principal.FindFirst("azp")
                               ?.Value;

        if (azp.HasContent() && azp.EqualsIgnoreCase(expected))
            return true;

        string? appid = principal.FindFirst("appid")
                                 ?.Value;

        if (appid.HasContent() && appid.EqualsIgnoreCase(expected))
            return true;

        return false;
    }

    private string? TryReadKid(string jwt)
    {
        try
        {
            // Only the key hint is needed here. ValidateToken still authenticates the full token.
            if (!_handler.CanReadToken(jwt))
                return null;

            int separator = jwt.IndexOf('.');
            return separator > 0 ? JwtHeader.Base64UrlDeserialize(jwt[..separator]).Kid : null;
        }
        catch
        {
            return null;
        }
    }


    [RequiresUnreferencedCode("Function attributes are discovered by runtime entry-point name.")]
    private static bool HasAllowAnonymousAttribute(FunctionContext ctx)
    {
        FunctionDefinition? def = ctx.FunctionDefinition;
        string? entryPoint = def?.EntryPoint; // e.g. "My.Namespace.MyClass.RunAsync"

        if (entryPoint.IsNullOrEmpty())
            return false;

        // Cache on entryPoint string (unique per function)
        if (_allowAnonCache.TryGetValue(entryPoint, out bool cached))
            return cached;

        int lastDot = entryPoint.LastIndexOf('.');
        if (lastDot < 1)
            return _allowAnonCache[entryPoint] = false;

        string typeName = entryPoint[..lastDot];
        string methodName = entryPoint[(lastDot + 1)..];

        // Resolve the type from already-loaded assemblies (fast, no file IO)
        Type? type = null;
        foreach (Assembly asm in AppDomain.CurrentDomain.GetAssemblies())
        {
            type = asm.GetType(typeName, throwOnError: false, ignoreCase: false);
            if (type is not null)
                break;
        }

        MethodInfo? method = type?.GetMethod(methodName, BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);

        bool hasAttr = method?.GetCustomAttribute<AllowAnonymousFunctionAttribute>() is not null;
        _allowAnonCache[entryPoint] = hasAttr;
        return hasAttr;
    }
}
