using System.Security.Cryptography;
using System.Text.Json;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Teams;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.Core.Handover;

// Independently reviewed protected record, not a signature or proof that
// referenced acceptance tests actually ran. No writer or activation here.
public sealed record G09Evidence(BrowserKeyRingBinding Binding,DateTimeOffset IssuedUtc,DateTimeOffset ExpiresUtc)
{
    public const string FileName="g09-browser-approval.json";
    public const int MaxBytes=16384;
    public static G09Evidence Parse(ReadOnlyMemory<byte> bytes,UnlockPilotScope scope,Uri origin,DateTimeOffset now)
    {
        if(bytes.IsEmpty||bytes.Length>MaxBytes||scope is null||origin is null||!origin.IsAbsoluteUri||
            !TunnelLaunchPolicy.IsAssignedOrigin(origin))throw Invalid();
        using var doc=JsonDocument.Parse(bytes);
        var r=doc.RootElement;
        string[] fields=["version","mode","provisioningId","g09Reference","installationId","serviceSid",
            "artifactSha256","runtimePackageSha256","tunnelApprovalSha256","origin","issuedUtc","expiresUtc",
            "providerCredentialPath","identity","csrf","expiry","revocation","noLeak"];
        if(r.ValueKind!=JsonValueKind.Object)throw Invalid();
        var names=r.EnumerateObject().Select(x=>x.Name).ToArray();
        if(names.Length!=fields.Length||!names.ToHashSet(StringComparer.Ordinal).SetEquals(fields))throw Invalid();
        string S(string key)=>r.GetProperty(key).ValueKind==JsonValueKind.String?r.GetProperty(key).GetString()!:throw Invalid();
        Guid Id(string key)=>Guid.TryParseExact(S(key),"D",out var id)&&id!=Guid.Empty?id:throw Invalid();
        DateTimeOffset Time(string key)=>DateTimeOffset.TryParseExact(S(key),"O",
            System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.None,out var t)&&
            t.Offset==TimeSpan.Zero?t:throw Invalid();
        var issued=Time("issuedUtc");var expires=Time("expiresUtc");
        var provisioning=Id("provisioningId");var g09=Id("g09Reference");
        var refs=new[]{provisioning,g09,Id("providerCredentialPath"),Id("identity"),Id("csrf"),Id("expiry"),Id("revocation"),Id("noLeak")};
        if(r.GetProperty("version").ValueKind!=JsonValueKind.Number||!r.GetProperty("version").TryGetInt32(out var v)||v!=1||
            S("mode")!="G09_BROWSER_HANDOVER"||Id("installationId")!=scope.InstallationId||
            S("serviceSid")!=scope.ServiceSid||S("artifactSha256")!=scope.ArtifactSha256||
            S("runtimePackageSha256")!=scope.RuntimePackageSha256||S("tunnelApprovalSha256")!=scope.TunnelApprovalSha256||
            S("origin")!=origin.AbsoluteUri||issued>now||expires<=now||expires<=issued||expires>scope.TunnelExpiresUtc||expires-issued>TimeSpan.FromHours(1)||
            refs.Distinct().Count()!=refs.Length)throw Invalid();
        var binding=new BrowserKeyRingBinding(provisioning,scope.InstallationId,scope.ServiceSid,
            scope.ArtifactSha256,g09,Convert.ToHexString(SHA256.HashData(bytes.Span)));
        if(!binding.IsValid)throw Invalid();
        return new(binding,issued,expires);
    }
    private static InvalidDataException Invalid()=>new("G09_EVIDENCE_INVALID");
}
