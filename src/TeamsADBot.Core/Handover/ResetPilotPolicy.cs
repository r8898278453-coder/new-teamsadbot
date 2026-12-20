using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Teams;
using TeamsADBot.Core.Tunnel;

namespace TeamsADBot.Core.Handover;

// Runtime scope is shared data only; no unlock approval or activation is
// accepted as reset authority. The key-ring binding must originate from an
// independent protected G09 reader, not from the reset approval itself.
public sealed record ResetPilotScope(UnlockPilotScope Runtime,BrowserKeyRingBinding KeyRing,Uri Origin);
public sealed record ResetPilotBinding(Guid ApprovalId,long Revision,string ApprovalSha256,
    string RuntimePackageSha256,string TunnelApprovalSha256,BrowserKeyRingBinding KeyRing,
    Guid ServiceInstance,DateTimeOffset IssuedUtc,DateTimeOffset ExpiresUtc);
public sealed record ResetActivationEvidence(ResetPilotBinding Binding,bool DurableResetActivationCurrent,
    bool ServiceAndTunnelCurrent,bool KeyRingReceiptCurrent,bool BrowserAuthenticationCurrent,
    bool G09Current,bool EmergencyStopped);
public sealed record ResetPilotPolicies(TeamsRuntimePolicy Teams,BrowserRuntimePolicy Browser);

// Source-only reset pilot candidate. No registered reader, native receipt writer,
// activation gate or route registration. All references are identifiers for
// independently reviewed evidence, not signatures or proof by themselves.
public sealed class ResetPilotPolicy
{
    public const int MaxBytes=32768;
    public const string FileName="reset-pilot-approval.json";
    public Guid ApprovalId {get;}
    public long Revision {get;}
    public DateTimeOffset IssuedUtc {get;}
    public DateTimeOffset ExpiresUtc {get;}
    public string ApprovalSha256 {get;}
    public Guid WebAppId {get;}
    public int SessionMinutes {get;}
    private readonly ResetPilotScope scope;
    private readonly Guid tenant;
    private readonly DateTimeOffset webSecretExpires;
    private readonly int passwordLength;
    private readonly IReadOnlyList<EngineerRecord> engineers;
    private readonly IReadOnlyDictionary<Guid,string> sids;
    private readonly TargetPolicy target;

    private ResetPilotPolicy(Guid id,long revision,DateTimeOffset issued,DateTimeOffset expires,string hash,
        ResetPilotScope scope,ReadOnlyPilotPolicy baseline,Guid webApp,int sessionMinutes,int passwordLength,
        DateTimeOffset webSecretExpires,IReadOnlySet<Guid> operators,IReadOnlySet<Guid> targets)
    {
        ApprovalId=id;Revision=revision;IssuedUtc=issued;ExpiresUtc=expires;ApprovalSha256=hash;
        this.scope=scope;tenant=baseline.TenantId;WebAppId=webApp;SessionMinutes=sessionMinutes;
        this.passwordLength=passwordLength;this.webSecretExpires=webSecretExpires;
        engineers=Array.AsReadOnly(baseline.Engineers.Select(e=>e with{ConfigurationRevision=revision,
            Permissions=EngineerPermissions.Status|(operators.Contains(e.ActorOid)?EngineerPermissions.Reset:EngineerPermissions.None)}).ToArray());
        sids=baseline.OperatorSids.ToFrozenDictionary();
        target=baseline.TargetPolicy with{UnlockEnabled=false,ResetEnabled=true,PilotAllowlist=targets.ToFrozenSet(),
            ProtectedSids=baseline.TargetPolicy.ProtectedSids.ToFrozenSet(StringComparer.OrdinalIgnoreCase),
            ProtectedObjectIds=baseline.TargetPolicy.ProtectedObjectIds.ToFrozenSet()};
    }

    public static ResetPilotPolicy Parse(ReadOnlyMemory<byte> bytes,ReadOnlyMemory<byte> config,
        ReadOnlyPilotPolicy baseline,ResetPilotScope scope,DateTimeOffset now)
    {
        if(bytes.IsEmpty||bytes.Length>MaxBytes||scope is null||scope.Runtime is null||
            scope.KeyRing is null||!scope.KeyRing.IsValid||!TunnelLaunchPolicy.IsAssignedOrigin(scope.Origin))
            throw Invalid();
        var runtime=scope.Runtime;var keyRing=scope.KeyRing;
        if(runtime.InstallationId==Guid.Empty||runtime.TunnelApprovalId==Guid.Empty||
            !Hash(runtime.ArtifactSha256)||!Hash(runtime.RuntimePackageSha256)||!Hash(runtime.TunnelApprovalSha256)||
            runtime.ServiceSid!=baseline.TargetPolicy.ServiceSid||keyRing.InstallationId!=runtime.InstallationId||
            keyRing.ServiceSid!=runtime.ServiceSid||keyRing.ArtifactSha256!=runtime.ArtifactSha256||
            !baseline.TargetPolicy.InventoryVerified||baseline.TargetPolicy.UnlockEnabled||baseline.TargetPolicy.ResetEnabled||
            ConfigurationDraftValidator.ValidateReadOnly(config)!=baseline.Revision)throw Invalid();
        FreshInstallConfiguration.ValidateReadOnly(config,runtime.ServiceSid);
        using var settings=JsonDocument.Parse(config);
        var root=settings.RootElement;var security=root.GetProperty("security");var rates=security.GetProperty("rateLimits");
        var handover=root.GetProperty("handover");var bot=root.GetProperty("azureBot");
        if(Ref(bot.GetProperty("tenantId"))!=baseline.TenantId||Ref(bot.GetProperty("appId"))!=baseline.BotAppId||
            root.GetProperty("activeDirectory").GetProperty("domainControllerFqdn").GetString()!=baseline.TargetPolicy.ApprovedDcFqdn||
            security.GetProperty("ticketRequired").GetBoolean()||security.GetProperty("forceChangeDefault").GetBoolean()||
            security.GetProperty("confirmationSeconds").GetInt32()!=300||
            rates.GetProperty("statusPerMinutePerEngineer").GetInt32()!=30||
            rates.GetProperty("confirmPerMinutePerEngineer").GetInt32()!=5||
            rates.GetProperty("resetPerHourPerEngineer").GetInt32()!=10||
            rates.GetProperty("writesPerHour").GetInt32()!=30)throw Invalid();
        Guid web=Ref(handover.GetProperty("webAppClientId"));
        string callback=new Uri(scope.Origin,"/signin-oidc").AbsoluteUri;
        string? secret=handover.GetProperty("webAppClientSecret").GetString();
        if(web==baseline.BotAppId||string.IsNullOrWhiteSpace(secret)||
            !handover.GetProperty("webAppSecretExpiryUtc").TryGetDateTimeOffset(out var secretExpiry)||
            secretExpiry<=now||handover.GetProperty("redirectUri").GetString()!=callback||
            root.GetProperty("tunnel").GetProperty("assignedHttpsOrigin").GetString()!=scope.Origin.AbsoluteUri)
            throw Invalid();
        int minutes=security.GetProperty("browserSessionMinutes").GetInt32();
        int length=security.GetProperty("generatedPasswordLength").GetInt32();

        using var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=5});var r=doc.RootElement;
        Shape(r,"version","mode","approvalId","installationId","host","serviceSid","artifactSha256",
            "runtimePackageSha256","runtimeApprovalId","runtimeRevision","tunnelApprovalId","tunnelApprovalSha256",
            "tenantId","botAppId","webAppId","origin","redirectUri","dcFqdn","keyRingProvisioningId","g09EvidenceSha256",
            "revision","issuedUtc","expiresUtc","operatorOids","targetGuids","passwordLength","sessionMinutes",
            "autoUnlock","forceChange","references");
        string Get(string k)=>r.GetProperty(k).GetString()??throw Invalid();
        Guid id=Ref(r.GetProperty("approvalId"));long revision=r.GetProperty("revision").GetInt64();
        if(r.GetProperty("version").GetInt32()!=1||Get("mode")!="RESET_ONLY_PILOT"||
            id==baseline.ApprovalId||id==runtime.TunnelApprovalId||id==keyRing.ProvisioningId||id==keyRing.G09Reference||
            revision<=baseline.Revision||Ref(r.GetProperty("installationId"))!=runtime.InstallationId||
            Get("host")!=runtime.Host||Get("serviceSid")!=runtime.ServiceSid||Get("artifactSha256")!=runtime.ArtifactSha256||
            Get("runtimePackageSha256")!=runtime.RuntimePackageSha256||Ref(r.GetProperty("runtimeApprovalId"))!=baseline.ApprovalId||
            r.GetProperty("runtimeRevision").GetInt64()!=baseline.Revision||Ref(r.GetProperty("tunnelApprovalId"))!=runtime.TunnelApprovalId||
            Get("tunnelApprovalSha256")!=runtime.TunnelApprovalSha256||Ref(r.GetProperty("tenantId"))!=baseline.TenantId||
            Ref(r.GetProperty("botAppId"))!=baseline.BotAppId||Ref(r.GetProperty("webAppId"))!=web||
            Get("origin")!=scope.Origin.AbsoluteUri||Get("redirectUri")!=callback||Get("dcFqdn")!=baseline.TargetPolicy.ApprovedDcFqdn||
            Ref(r.GetProperty("keyRingProvisioningId"))!=keyRing.ProvisioningId||Get("g09EvidenceSha256")!=keyRing.ApprovalSha256||
            r.GetProperty("passwordLength").GetInt32()!=length||r.GetProperty("sessionMinutes").GetInt32()!=minutes||
            r.GetProperty("autoUnlock").GetBoolean()||r.GetProperty("forceChange").GetBoolean())throw Invalid();

        var refs=r.GetProperty("references");
        Shape(refs,"G01","G02","G03","G04","G05","G06","G07","G08","G09","G10","G11","G12",
            "delegatedReset","deniedUnrelatedRights","labResetAcceptance","actorMapping","emergencyStop",
            "providerCredentialPath","browserIdentityAndNoLeak");
        foreach(var item in refs.EnumerateObject())_=Ref(item.Value);
        if(Ref(refs.GetProperty("G09"))!=keyRing.G09Reference||
            new[]{"G05","G09","G12","delegatedReset","deniedUnrelatedRights","labResetAcceptance",
                "providerCredentialPath","browserIdentityAndNoLeak"}.Select(k=>Ref(refs.GetProperty(k))).Distinct().Count()!=8)
            throw Invalid();
        var issued=Time(r.GetProperty("issuedUtc"));var expires=Time(r.GetProperty("expiresUtc"));
        if(issued>now||expires<=now||expires<=issued||expires-issued>TimeSpan.FromHours(1)||
            expires>baseline.ExpiresUtc||expires>runtime.TunnelExpiresUtc||expires>secretExpiry)throw Invalid();
        var operators=Ids(r.GetProperty("operatorOids"),256);var targets=Ids(r.GetProperty("targetGuids"),4096);
        foreach(var oid in operators)
        {
            var found=baseline.Engineers.Where(e=>e.ActorOid==oid).Take(2).ToArray();
            if(found.Length!=1||found[0].TenantId!=baseline.TenantId||found[0].Permissions!=EngineerPermissions.Status||
                !baseline.Resolve(found[0]).MappingVerified||!baseline.Resolve(found[0]).Authorized)throw Invalid();
        }
        if(targets.Contains(baseline.TargetPolicy.ServiceObjectId)||targets.Overlaps(baseline.TargetPolicy.ProtectedObjectIds)||
            baseline.TargetPolicy.PilotAllowlist is {} prior&&!targets.IsSubsetOf(prior))throw Invalid();
        return new(id,revision,issued,expires,ReadOnlyRuntimeRevision.Digest(bytes.Span),scope,baseline,web,minutes,length,
            secretExpiry,operators,targets);
    }

    public ResetPilotBinding BindActivation(Guid serviceInstance)=>new(ApprovalId,Revision,ApprovalSha256,
        scope.Runtime.RuntimePackageSha256,scope.Runtime.TunnelApprovalSha256,scope.KeyRing,serviceInstance,IssuedUtc,ExpiresUtc);

    // Future trusted service supplies independently verified current evidence.
    // No optional auto-unlock/force-change batch, no default unlock grant.
    // Both policies share the exact revision, roster, origin and target scope.
    public ResetPilotPolicies? Compose(Guid serviceInstance,ResetActivationEvidence evidence,DateTimeOffset now)
    {
        if(serviceInstance==Guid.Empty||evidence is null||evidence.Binding!=BindActivation(serviceInstance)||
            now<IssuedUtc||now>=ExpiresUtc||now>=webSecretExpires||!evidence.DurableResetActivationCurrent||
            !evidence.ServiceAndTunnelCurrent||!evidence.KeyRingReceiptCurrent||!evidence.BrowserAuthenticationCurrent||
            !evidence.G09Current||evidence.EmergencyStopped)return null;
        OperatorIdentity Resolve(EngineerRecord e)=>e.TenantId==tenant&&e.ConfigurationRevision==Revision&&e.Active&&e.VerifiedMember&&
            engineers.Contains(e)&&sids.TryGetValue(e.ActorOid,out var sid)?new(true,true,sid,false):new(false,false,null,false);
        return new(new(tenant,Revision,engineers,target,Resolve,true,true,scope.Origin),
            new(tenant,Revision,engineers,new(true,true,true,false,false,false),target,Resolve,passwordLength));
    }

    private static HashSet<Guid> Ids(JsonElement e,int max)
    {
        if(e.ValueKind!=JsonValueKind.Array||e.GetArrayLength()<1||e.GetArrayLength()>max)throw Invalid();
        var result=new HashSet<Guid>();foreach(var value in e.EnumerateArray())if(!result.Add(Ref(value)))throw Invalid();
        return result;
    }
    private static bool Hash(string? value)=>value is {Length:64}&&value.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static Guid Ref(JsonElement e)=>Guid.TryParseExact(e.GetString(),"D",out var g)&&g!=Guid.Empty?g:throw Invalid();
    private static DateTimeOffset Time(JsonElement e)=>DateTimeOffset.TryParseExact(e.GetString(),"O",CultureInfo.InvariantCulture,
        DateTimeStyles.None,out var t)&&t.Offset==TimeSpan.Zero?t:throw Invalid();
    private static void Shape(JsonElement e,params string[] fields)
    {
        if(e.ValueKind!=JsonValueKind.Object)throw Invalid();
        var names=new HashSet<string>(fields,StringComparer.Ordinal);
        foreach(var item in e.EnumerateObject())if(!names.Remove(item.Name))throw Invalid();
        if(names.Count!=0)throw Invalid();
    }
    private static InvalidDataException Invalid()=>new("RESET_PILOT_DENIED");
}
