using System.Text.Json;
using System.Text.Json.Nodes;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Directory;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;

public sealed class UnlockPilotPolicyTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly Guid Tenant=Guid.NewGuid(),Bot=Guid.NewGuid(),Actor=Guid.NewGuid(),Reader=Guid.NewGuid(),
        ServiceObject=Guid.NewGuid(),Target=Guid.NewGuid(),Protected=Guid.NewGuid(),RuntimeId=Guid.NewGuid();
    private const string Domain="S-1-5-21-1-2-3",Service=Domain+"-1001",Operator=Domain+"-1002",ReadOperator=Domain+"-1003";
    private static readonly UnlockPilotScope Scope=new("FIXTURE",Service,Guid.NewGuid(),new string('A',64),
        new string('B',64),Guid.NewGuid(),new string('C',64),Now.AddMinutes(40));
    private static ReadOnlyPilotPolicy ReadOnly()=>new(RuntimeId,Tenant,Bot,2,Now.AddMinutes(45),
        "https://smba.trafficmanager.net/fixture/","fixture-bot",Domain,ServiceObject,
        [new(Tenant,Actor,true,true,EngineerPermissions.Status,2),new(Tenant,Reader,true,true,EngineerPermissions.Status,2)],
        new Dictionary<Guid,string>{{Actor,Operator},{Reader,ReadOperator}},
        new("dc01.example.invalid",Service,ServiceObject,new HashSet<string>(),new HashSet<Guid>{Protected},
            new HashSet<Guid>{Target},true),new HashSet<string>());
    private static string Ref()=>Guid.NewGuid().ToString("D");
    private static JsonObject Config()
    {
        var d=JsonNode.Parse(ConfigurationDraftValidator.DisabledExample)!.AsObject();
        d["revision"]=2;d["azureBot"]!["tenantId"]=Tenant.ToString("D");d["azureBot"]!["appId"]=Bot.ToString("D");
        d["activeDirectory"]!["serviceAccountSid"]=Service;d["activeDirectory"]!["serviceAccountUpn"]="svc@example.invalid";
        d["security"]!["readOnlyEnabled"]=true;
        d["authorizedEngineers"]=JsonSerializer.SerializeToNode(new[]{(Actor,Operator),(Reader,ReadOperator)}.Select(x=>new{
            tenantId=Tenant.ToString("D"),oid=x.Item1.ToString("D"),upn=x.Item1.ToString("N")+"@example.invalid",
            mappedAdSid=x.Item2,role="Engineer",verificationReference=Ref(),notes="",active=true,verifiedMember=true,
            permittedActions=new[]{"status"}}));
        return d;
    }
    private static JsonObject Record()
    {
        var refs=new JsonObject();
        foreach(var n in new[]{"G01","G02","G03","G04","G05","G06","G07","G08","G10","G11","G12",
            "delegatedUnlock","deniedUnrelatedRights","labUnlockAcceptance","actorMapping","emergencyStop"})refs[n]=Ref();
        return JsonSerializer.SerializeToNode(new{version=1,mode="UNLOCK_ONLY_PILOT",approvalId=Ref(),
            installationId=Scope.InstallationId.ToString("D"),host=Scope.Host,serviceSid=Service,artifactSha256=Scope.ArtifactSha256,
            runtimePackageSha256=Scope.RuntimePackageSha256,runtimeApprovalId=RuntimeId.ToString("D"),runtimeRevision=2,
            tunnelApprovalId=Scope.TunnelApprovalId.ToString("D"),tunnelApprovalSha256=Scope.TunnelApprovalSha256,
            tenantId=Tenant.ToString("D"),botAppId=Bot.ToString("D"),dcFqdn="dc01.example.invalid",revision=3,
            issuedUtc=Now.ToString("O"),expiresUtc=Now.AddMinutes(30).ToString("O"),
            operatorOids=new[]{Actor.ToString("D")},targetGuids=new[]{Target.ToString("D")},references=refs})!.AsObject();
    }
    private static UnlockPilotPolicy Parse(JsonObject r,JsonObject? config=null)=>UnlockPilotPolicy.Parse(
        JsonSerializer.SerializeToUtf8Bytes(r),JsonSerializer.SerializeToUtf8Bytes(config??Config()),ReadOnly(),Scope,Now);
    private static UnlockActivationEvidence Proof(UnlockPilotPolicy p)=>new(p.ApprovalSha256,Scope.RuntimePackageSha256,
        Scope.TunnelApprovalSha256,p.Revision,true,true,false);
    [Fact]
    public void ExactApprovalNarrowsRosterAndTargetAndNeverEnablesReset()
    {
        var p=Parse(Record());var runtime=Assert.IsType<TeamsRuntimePolicy>(p.Compose(Proof(p),Now));
        Assert.Equal(3L,runtime.Revision);Assert.True(runtime.TargetPolicy.UnlockEnabled);
        Assert.False(runtime.TargetPolicy.ResetEnabled);Assert.False(runtime.ResetInitiationEnabled);
        Assert.Equal(new[]{Target},runtime.TargetPolicy.PilotAllowlist!.ToArray());
        Assert.Equal(EngineerPermissions.Status|EngineerPermissions.Unlock,runtime.Engineers.Single(e=>e.ActorOid==Actor).Permissions);
        Assert.Equal(EngineerPermissions.Status,runtime.Engineers.Single(e=>e.ActorOid==Reader).Permissions);
        Assert.Equal(Operator,runtime.ResolveOperator(runtime.Engineers.Single(e=>e.ActorOid==Actor)).AdSid);
        Assert.False(runtime.ResolveOperator(ReadOnly().Engineers[0]).Authorized);
    }
    [Theory]
    [InlineData("mode","READ_ONLY_PILOT")]
    [InlineData("runtimePackageSha256","wrong")]
    [InlineData("tunnelApprovalSha256","wrong")]
    [InlineData("tenantId","00000000-0000-0000-0000-000000000001")]
    [InlineData("dcFqdn","other.example.invalid")]
    public void ChangedScopeDenied(string field,string value)
    {
        var r=Record();r[field]=value;Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Theory]
    [InlineData("G05")]
    [InlineData("G12")]
    [InlineData("labUnlockAcceptance")]
    [InlineData("deniedUnrelatedRights")]
    public void RequiredIndependentEvidenceCannotBeOmitted(string field)
    {
        var r=Record();r["references"]!.AsObject().Remove(field);Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Fact]
    public void UnknownOperatorExpandedTargetAndProtectedTargetDenied()
    {
        var r=Record();r["operatorOids"]=new JsonArray(JsonValue.Create(Ref()));Assert.Throws<InvalidDataException>(()=>Parse(r));
        r=Record();r["targetGuids"]=new JsonArray(JsonValue.Create(Ref()));Assert.Throws<InvalidDataException>(()=>Parse(r));
        r=Record();r["targetGuids"]=new JsonArray(JsonValue.Create(Protected.ToString("D")));Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Fact]
    public void StaleRevisionAndApprovalOutlivingTunnelDenied()
    {
        var r=Record();r["revision"]=2;Assert.Throws<InvalidDataException>(()=>Parse(r));
        r=Record();r["expiresUtc"]=Now.AddMinutes(41).ToString("O");Assert.Throws<InvalidDataException>(()=>Parse(r));
    }
    [Fact]
    public void ParsedApprovalCannotBypassActivationAndStopOrRevoke()
    {
        var p=Parse(Record());var proof=Proof(p);
        Assert.Null(p.Compose(proof with{DurableActivationCurrent=false},Now));
        Assert.Null(p.Compose(proof with{ServiceAndTunnelCurrent=false},Now));
        Assert.Null(p.Compose(proof with{EmergencyStopped=true},Now));
        Assert.Null(p.Compose(proof with{Revision=2},Now));
        Assert.Null(p.Compose(proof with{ApprovalSha256=new string('F',64)},Now));
        Assert.Null(p.Compose(proof with{TunnelApprovalSha256=new string('F',64)},Now));
        Assert.Null(p.Compose(proof,Now.AddMinutes(30)));
    }
    [Fact]
    public void StricterSettingsCannotBeIgnored()
    {
        var c=Config();c["security"]!["ticketRequired"]=true;Assert.Throws<InvalidDataException>(()=>Parse(Record(),c));
        c=Config();c["security"]!["confirmationSeconds"]=60;Assert.Throws<InvalidDataException>(()=>Parse(Record(),c));
        c=Config();c["security"]!["rateLimits"]!["writesPerHour"]=5;Assert.Throws<InvalidDataException>(()=>Parse(Record(),c));
    }
    private sealed class ActivationFixture:IDisposable
    {
        private sealed class Paths:IProtectedPathVerifier
        {public bool IsApproved(string path,bool directory)=>true;}
        private sealed class Clock(ActivationFixture owner):TimeProvider
        {public override DateTimeOffset GetUtcNow()=>owner.Time;}
        private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-service-activation-"+Guid.NewGuid().ToString("N"));
        private string Db=>Path.Combine(folder,"audit.db");
        public string MarkerPath=>Path.Combine(folder,"emergency-write-stop");
        public DateTimeOffset Time=Now;
        public bool ScopeCurrent=true,Storage=true,Admin=true;
        public readonly UnlockPilotPolicy Policy=Parse(Record());
        public ActivationFixture()
        {
            System.IO.Directory.CreateDirectory(folder);
            using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
            var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
            File.WriteAllBytes(MarkerPath,[1]);
        }
        public OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>Storage);
        public UnlockServiceActivation Service()=>new(Ledger(),new UnlockActivationMarker(folder,new Paths()),new Clock(this),_=>ScopeCurrent);
        public UnlockServiceChallenge Issue(UnlockServiceActivation service)=>Assert.IsType<UnlockServiceChallenge>(service.TryIssue(Policy,()=>Admin));
        public string Apply(UnlockServiceChallenge challenge)
        {
            var result=UnlockActivationTransaction.Execute(Ledger(),challenge.Binding,new UnlockActivationMarker(folder,new Paths()),
                ()=>Admin?Operator:null,()=>ScopeCurrent&&Admin,()=>true,new Clock(this));
            Assert.True(result.ReadyForServiceAcknowledgement);
            return Assert.IsType<string>(result.AppliedReceiptId);
        }
        public void Dispose()=>System.IO.Directory.Delete(folder,true);
    }
    [Fact]
    public void ServiceRequiresExplicitAcknowledgementOfExactAppliedReceipt()
    {
        using var f=new ActivationFixture();var s=f.Service();
        Assert.Null(s.Current());var c=f.Issue(s);Assert.Null(s.Current());
        string receipt=f.Apply(c);Assert.Null(s.Current());
        Assert.True(s.Acknowledge(c,receipt,()=>f.Admin));
        var p=Assert.IsType<TeamsRuntimePolicy>(s.Current());Assert.True(p.TargetPolicy.UnlockEnabled);
        Assert.False(p.TargetPolicy.ResetEnabled);Assert.False(p.ResetInitiationEnabled);
        Assert.False(s.Acknowledge(c,receipt,()=>true));
    }
    [Fact]
    public void WrongReceiptConsumesAuthenticatedChallenge()
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);var receipt=f.Apply(c);
        Assert.False(s.Acknowledge(c,Guid.NewGuid().ToString("N"),()=>true));
        Assert.Equal(UnlockServiceState.Revoked,s.State);Assert.Null(s.Current());
        Assert.False(s.Acknowledge(c,receipt,()=>true));
    }
    [Fact]
    public void WrongChallengeAndUnauthorizedAdministratorDenied()
    {
        using var f=new ActivationFixture();var s=f.Service();
        Assert.Null(s.TryIssue(f.Policy,()=>false));var c=f.Issue(s);var receipt=f.Apply(c);
        Assert.False(s.Acknowledge(c,receipt,()=>false));
        Assert.Equal(UnlockServiceState.AwaitingAdministrator,s.State);
        Assert.False(s.Acknowledge(c with{ChallengeId=Guid.NewGuid()},receipt,()=>true));
        Assert.Null(s.Current());Assert.False(s.Acknowledge(c,receipt,()=>true));
    }
    [Fact]
    public void AdministratorCrashAfterReleaseWithoutAckNeverEnables()
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);var receipt=f.Apply(c);
        f.Time=c.ExpiresUtc;Assert.Null(s.Current());Assert.Equal(UnlockServiceState.Revoked,s.State);
        Assert.False(s.Acknowledge(c,receipt,()=>true));Assert.Null(s.TryIssue(f.Policy,()=>true));
    }
    [Fact]
    public void RestartWithReleasedMarkerRequiresLocalRecoveryAndNeverAdoptsReceipt()
    {
        using var f=new ActivationFixture();var old=f.Service();var c=f.Issue(old);var receipt=f.Apply(c);
        Assert.True(old.Acknowledge(c,receipt,()=>true));
        var restarted=f.Service();Assert.Equal(UnlockServiceState.RecoveryRequired,restarted.State);
        Assert.Null(restarted.Current());Assert.False(restarted.Acknowledge(c,receipt,()=>true));
        File.WriteAllBytes(f.MarkerPath,[1]);Assert.Null(restarted.TryIssue(f.Policy,()=>true));
        var fresh=f.Service();var next=f.Issue(fresh);Assert.NotEqual(c.Binding.ServiceInstance,next.Binding.ServiceInstance);
        Assert.Null(fresh.Current());Assert.False(f.Ledger().IsCurrentUnlockActivation(next.Binding,f.Time));
    }
    [Theory]
    [InlineData("stop")]
    [InlineData("scope")]
    [InlineData("storage")]
    [InlineData("expiry")]
    public void ObservedRevocationIsStickyEvenIfExternalConditionRecovers(string reason)
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);var receipt=f.Apply(c);
        Assert.True(s.Acknowledge(c,receipt,()=>true));Assert.NotNull(s.Current());
        switch(reason){case "stop":File.WriteAllBytes(f.MarkerPath,[1]);break;
            case "scope":f.ScopeCurrent=false;break;case "storage":f.Storage=false;break;
            default:f.Time=f.Policy.ExpiresUtc;break;}
        Assert.Null(s.Current());Assert.Equal(UnlockServiceState.Revoked,s.State);
        File.WriteAllBytes(f.MarkerPath,[0]);f.ScopeCurrent=true;f.Storage=true;f.Time=Now;
        Assert.Null(s.Current());Assert.Null(s.TryIssue(f.Policy,()=>true));
    }
    [Fact]
    public void InterruptedPrepareWithReleasedMarkerCannotAcknowledge()
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);
        f.Ledger().RecordUnlockActivation(c.Binding,"PREPARED",()=>Operator,()=>true,()=>true,Now);
        File.WriteAllBytes(f.MarkerPath,[0]);
        Assert.False(s.Acknowledge(c,Guid.NewGuid().ToString("N"),()=>true));Assert.Null(s.Current());
        Assert.Equal(UnlockServiceState.RecoveryRequired,f.Service().State);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void MissingReceiptCannotFallBackToGeneralPairCheck(string? receipt)
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);_=f.Apply(c);
        Assert.False(s.Acknowledge(c,receipt!,()=>true));
        Assert.Equal(UnlockServiceState.Revoked,s.State);Assert.Null(s.Current());
    }

    [Fact]
    public void InstalledTransitionDeniesPublicUntilExactAcknowledgement()
    {
        using var f=new ActivationFixture();var s=f.Service();
        Assert.True(s.TransportAllowed());Assert.True(s.ReadOnlyAllowed());
        var c=f.Issue(s);Assert.True(s.TransportAllowed());Assert.False(s.ReadOnlyAllowed());Assert.Null(s.Current());
        string receipt=f.Apply(c);Assert.True(s.TransportAllowed());Assert.False(s.ReadOnlyAllowed());Assert.Null(s.Current());
        Assert.True(s.Acknowledge(c,receipt,()=>true));Assert.True(s.TransportAllowed());
        Assert.False(s.ReadOnlyAllowed());Assert.True(s.Current()!.TargetPolicy.UnlockEnabled);
        Assert.False(s.Current()!.TargetPolicy.ResetEnabled);
    }
    [Fact]
    public void UnpreparedMarkerReleaseClosesTransportAndCannotRecover()
    {
        using var f=new ActivationFixture();var s=f.Service();_=f.Issue(s);
        File.WriteAllBytes(f.MarkerPath,[0]);Assert.False(s.TransportAllowed());
        File.WriteAllBytes(f.MarkerPath,[1]);Assert.False(s.TransportAllowed());Assert.False(s.ReadOnlyAllowed());
        Assert.Equal(UnlockServiceState.Revoked,s.State);
    }
    [Fact]
    public void PreparedReleaseAllowsTransportOnlyNotPublicPolicy()
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);
        f.Ledger().RecordUnlockActivation(c.Binding,"PREPARED",()=>Operator,()=>true,()=>true,Now);
        File.WriteAllBytes(f.MarkerPath,[0]);
        Assert.True(s.TransportAllowed());Assert.Null(s.Current());Assert.False(s.ReadOnlyAllowed());
        f.Time=c.ExpiresUtc;Assert.False(s.TransportAllowed());Assert.Null(s.Current());
    }
    [Fact]
    public void EmergencyReceiptAfterChallengeBeforePrepareInvalidatesHandshake()
    {
        using var f=new ActivationFixture();var s=f.Service();_=f.Issue(s);
        f.Ledger().RecordEmergencyDisable(()=>Operator,()=>true,()=>true,Now);
        Assert.False(s.TransportAllowed());Assert.Null(s.Current());Assert.False(s.ReadOnlyAllowed());
    }
    [Fact]
    public void TunnelChildLossDuringActivationPermanentlyDeniesNewChildAndWrites()
    {
        using var f=new ActivationFixture();var s=f.Service();
        s.ChildLost();Assert.True(s.TransportAllowed());
        var c=f.Issue(s);string receipt=f.Apply(c);Assert.True(s.Acknowledge(c,receipt,()=>true));
        s.ChildLost();Assert.False(s.TransportAllowed());Assert.False(s.ReadOnlyAllowed());Assert.Null(s.Current());
        File.WriteAllBytes(f.MarkerPath,[1]);Assert.False(s.TransportAllowed());
    }
    [Fact]
    public void DurableTerminalReceiptDuringPendingDeniesTransport()
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);
        f.Ledger().RecordUnlockActivation(c.Binding,"PREPARED",()=>Operator,()=>true,()=>true,Now);
        File.WriteAllBytes(f.MarkerPath,[0]);
        f.Ledger().RecordUnlockActivation(c.Binding,"OUTCOME_UNKNOWN",()=>Operator,()=>true,()=>true,Now);
        Assert.False(s.TransportAllowed());Assert.Null(s.Current());
    }

    [Fact]
    public void ReadOnlyProofsCanRunInsideDurableAuditWriterRecheck()
    {
        using var f=new ActivationFixture();var s=f.Service();var c=f.Issue(s);
        var l=f.Ledger();var tunnel=Guid.NewGuid();
        l.RecordTunnelPilot(tunnel,Service,"PREPARED",Now,()=>true,true);
        l.RecordTunnelPilot(tunnel,Service,"SUCCESS_VERIFIED",Now,()=>true,true);
        bool Current()=>l.UnlockEmergencyFence()==0&&l.IsCurrentReadOnlyTunnelProof(tunnel,Service);
        l.RecordUnlockActivation(c.Binding,"PREPARED",()=>Operator,Current,()=>true,Now);
        File.WriteAllBytes(f.MarkerPath,[0]);
        string receipt=l.RecordUnlockActivation(c.Binding,"APPLIED",()=>Operator,
            ()=>Current()&&l.HasCurrentUnlockPreparation(c.Binding,Now),()=>true,Now);
        Assert.True(s.Acknowledge(c,receipt,()=>true));
    }

    [Fact]
    public void LocalReviewSummarizesExactScopeWithoutComposingWriteAuthority()
    {
        var p=Parse(Record());var r=p.Review();
        Assert.Equal(p.ApprovalId,r.ApprovalId);Assert.Equal(p.ApprovalSha256,r.ApprovalSha256);
        Assert.Equal(p.Revision,r.Revision);Assert.Equal(p.ExpiresUtc,r.ExpiresUtc);
        Assert.Equal(Scope.InstallationId,r.InstallationId);Assert.Equal(Scope.RuntimePackageSha256,r.RuntimePackageSha256);
        Assert.Equal(Scope.TunnelApprovalId,r.TunnelApprovalId);Assert.Equal(Scope.TunnelApprovalSha256,r.TunnelApprovalSha256);
        Assert.Equal(Tenant,r.TenantId);Assert.Equal("dc01.example.invalid",r.DcFqdn);
        Assert.Equal(1,r.OperatorCount);Assert.Equal(1,r.TargetCount);
        Assert.Null(p.Compose(Proof(p) with{DurableActivationCurrent=false},Now));
    }

    private static readonly Guid Web=Guid.NewGuid(),ResetInstance=Guid.NewGuid();
    private static readonly Uri ResetOrigin=new("https://fixture.ngrok-free.app/");
    private static readonly BrowserKeyRingBinding KeyRing=new(Guid.NewGuid(),Scope.InstallationId,Service,
        Scope.ArtifactSha256,Guid.NewGuid(),new string('D',64));
    private static readonly ResetPilotScope ResetScope=new(Scope,KeyRing,ResetOrigin);
    private static JsonObject ResetConfig()
    {
        var c=Config();
        c["tunnel"]!["assignedHttpsOrigin"]=ResetOrigin.AbsoluteUri;
        c["handover"]!["webAppClientId"]=Web.ToString("D");
        c["handover"]!["webAppClientSecret"]="synthetic-fixture-only";
        c["handover"]!["webAppSecretExpiryUtc"]=Now.AddHours(1).ToString("O");
        c["handover"]!["redirectUri"]=new Uri(ResetOrigin,"/signin-oidc").AbsoluteUri;
        return c;
    }
    private static JsonObject ResetRecord()
    {
        var r=Record();r["mode"]="RESET_ONLY_PILOT";r["revision"]=4;
        r["webAppId"]=Web.ToString("D");r["origin"]=ResetOrigin.AbsoluteUri;
        r["redirectUri"]=new Uri(ResetOrigin,"/signin-oidc").AbsoluteUri;
        r["keyRingProvisioningId"]=KeyRing.ProvisioningId.ToString("D");r["g09EvidenceSha256"]=KeyRing.ApprovalSha256;
        r["passwordLength"]=16;r["sessionMinutes"]=15;r["autoUnlock"]=false;r["forceChange"]=false;
        var refs=r["references"]!.AsObject();refs.Remove("delegatedUnlock");refs.Remove("labUnlockAcceptance");
        refs["G09"]=KeyRing.G09Reference.ToString("D");refs["delegatedReset"]=Ref();refs["labResetAcceptance"]=Ref();
        refs["providerCredentialPath"]=Ref();refs["browserIdentityAndNoLeak"]=Ref();
        return r;
    }
    private static ResetPilotPolicy ParseReset(JsonObject r,JsonObject? c=null,ResetPilotScope? scope=null)=>
        ResetPilotPolicy.Parse(JsonSerializer.SerializeToUtf8Bytes(r),JsonSerializer.SerializeToUtf8Bytes(c??ResetConfig()),
            ReadOnly(),scope??ResetScope,Now);
    private static ResetActivationEvidence ResetProof(ResetPilotPolicy p)=>
        new(p.BindActivation(ResetInstance),true,true,true,true,true,false);
    [Fact]
    public void IndependentResetPolicyComposesExactSharedScopeWithoutUnlockOrOptionalFlags()
    {
        var p=ParseReset(ResetRecord());var pair=Assert.IsType<ResetPilotPolicies>(p.Compose(ResetInstance,ResetProof(p),Now));
        Assert.Equal(pair.Teams.Revision,pair.Browser.Revision);Assert.Same(pair.Teams.Engineers,pair.Browser.Engineers);
        Assert.Same(pair.Teams.TargetPolicy,pair.Browser.TargetPolicy);
        Assert.Equal(ResetOrigin,pair.Teams.ApprovedResetOrigin);Assert.True(pair.Teams.ResetInitiationEnabled);
        Assert.True(pair.Browser.TargetPolicy.ResetEnabled);Assert.False(pair.Browser.TargetPolicy.UnlockEnabled);
        Assert.False(pair.Browser.Approval.AutoUnlockApproved);Assert.False(pair.Browser.Approval.ForceChangeApproved);
        Assert.False(pair.Browser.Approval.AtomicBatchProven);
        Assert.Equal(EngineerPermissions.Status|EngineerPermissions.Reset,pair.Teams.Engineers.Single(e=>e.ActorOid==Actor).Permissions);
        Assert.Equal(EngineerPermissions.Status,pair.Teams.Engineers.Single(e=>e.ActorOid==Reader).Permissions);
        Assert.Equal(Operator,pair.Browser.ResolveOperator(pair.Browser.Engineers.Single(e=>e.ActorOid==Actor)).AdSid);
        Assert.False(pair.Browser.ResolveOperator(ReadOnly().Engineers[0]).Authorized);
        Assert.Equal(new[]{Target},pair.Browser.TargetPolicy.PilotAllowlist!.ToArray());
    }
    [Theory]
    [InlineData("G05")]
    [InlineData("G09")]
    [InlineData("G12")]
    [InlineData("providerCredentialPath")]
    [InlineData("browserIdentityAndNoLeak")]
    [InlineData("labResetAcceptance")]
    [InlineData("deniedUnrelatedRights")]
    public void ResetRequiresAllIndependentGateReferences(string field)
    {
        var r=ResetRecord();r["references"]!.AsObject().Remove(field);
        Assert.Throws<InvalidDataException>(()=>ParseReset(r));
    }
    [Theory]
    [InlineData("mode","UNLOCK_ONLY_PILOT")]
    [InlineData("origin","https://other.ngrok-free.app/")]
    [InlineData("redirectUri","https://fixture.ngrok-free.app/other")]
    [InlineData("webAppId","00000000-0000-0000-0000-000000000001")]
    [InlineData("g09EvidenceSha256","bad")]
    [InlineData("keyRingProvisioningId","00000000-0000-0000-0000-000000000001")]
    public void ResetApprovalCannotSubstituteScope(string field,string value)
    {
        var r=ResetRecord();r[field]=value;Assert.Throws<InvalidDataException>(()=>ParseReset(r));
    }
    [Fact]
    public void ResetDeniesOptionalBatchFlagsAndExpandedTarget()
    {
        var r=ResetRecord();r["autoUnlock"]=true;Assert.Throws<InvalidDataException>(()=>ParseReset(r));
        r=ResetRecord();r["forceChange"]=true;Assert.Throws<InvalidDataException>(()=>ParseReset(r));
        r=ResetRecord();r["targetGuids"]=new JsonArray(JsonValue.Create(Protected.ToString("D")));
        Assert.Throws<InvalidDataException>(()=>ParseReset(r));
    }
    [Fact]
    public void ResetDeniesExpiredWebSecretAndBotAppReuse()
    {
        var c=ResetConfig();c["handover"]!["webAppSecretExpiryUtc"]=Now.ToString("O");
        Assert.Throws<InvalidDataException>(()=>ParseReset(ResetRecord(),c));
        c=ResetConfig();c["handover"]!["webAppClientId"]=Bot.ToString("D");
        Assert.Throws<InvalidDataException>(()=>ParseReset(ResetRecord(),c));
    }
    [Fact]
    public void ResetCannotComposeFromUnlockOrStaleOrRevokedEvidence()
    {
        var p=ParseReset(ResetRecord());var e=ResetProof(p);
        Assert.Null(p.Compose(ResetInstance,e with{DurableResetActivationCurrent=false},Now));
        Assert.Null(p.Compose(ResetInstance,e with{ServiceAndTunnelCurrent=false},Now));
        Assert.Null(p.Compose(ResetInstance,e with{KeyRingReceiptCurrent=false},Now));
        Assert.Null(p.Compose(ResetInstance,e with{BrowserAuthenticationCurrent=false},Now));
        Assert.Null(p.Compose(ResetInstance,e with{G09Current=false},Now));
        Assert.Null(p.Compose(ResetInstance,e with{EmergencyStopped=true},Now));
        Assert.Null(p.Compose(Guid.NewGuid(),e,Now));
        Assert.Null(p.Compose(ResetInstance,e,Now.AddMinutes(30)));
        Assert.Null(p.Compose(ResetInstance,e with{Binding=e.Binding with{ApprovalSha256=Parse(Record()).ApprovalSha256}},Now));
    }
    [Fact]
    public void ResetRejectsDifferentKeyRingAndStricterUnimplementedLimits()
    {
        var c=ResetConfig();c["security"]!["rateLimits"]!["resetPerHourPerEngineer"]=1;
        Assert.Throws<InvalidDataException>(()=>ParseReset(ResetRecord(),c));
        Assert.Throws<InvalidDataException>(()=>ParseReset(ResetRecord(),scope:ResetScope with{
            KeyRing=KeyRing with{InstallationId=Guid.NewGuid()}}));
        var r=ResetRecord();r["references"]!["G12"]=r["references"]!["G05"]!.GetValue<string>();
        Assert.Throws<InvalidDataException>(()=>ParseReset(r));
    }

    private sealed class ResetServiceFixture:IDisposable
    {
        private sealed class Paths:IProtectedPathVerifier{public bool IsApproved(string path,bool directory)=>true;}
        private sealed class Clock(ResetServiceFixture owner):TimeProvider
        {public override DateTimeOffset GetUtcNow()=>owner.Time;}
        private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-reset-service-"+Guid.NewGuid().ToString("N"));
        private string Db=>Path.Combine(folder,"audit.db");
        public string MarkerPath=>Path.Combine(folder,"emergency-write-stop");
        public DateTimeOffset Time=Now;
        public bool ScopeCurrent=true,Storage=true;
        public string? Admin=Operator;
        public readonly ResetPilotPolicy Policy=ParseReset(ResetRecord());
        public ResetServiceFixture()
        {
            System.IO.Directory.CreateDirectory(folder);
            using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
            var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
            File.WriteAllBytes(MarkerPath,[1]);l=Ledger();
            l.RecordBrowserKeyRingProvisioning(KeyRing,"PREPARED",()=>Operator,()=>true,Now);
            l.RecordBrowserKeyRingProvisioning(KeyRing,"APPLIED",()=>Operator,()=>true,Now);
        }
        public OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>Storage);
        public ResetServiceActivation Service()=>new(Ledger(),new UnlockActivationMarker(folder,new Paths()),new Clock(this),_=>ScopeCurrent);
        public ResetServiceChallenge Issue(ResetServiceActivation s)=>Assert.IsType<ResetServiceChallenge>(s.TryIssue(Policy,()=>Admin));
        public string Apply(ResetServiceChallenge c)
        {
            var r=ResetActivationTransaction.Execute(Ledger(),c.Binding,c.EmergencyFence,c.AdministratorSid,
                new UnlockActivationMarker(folder,new Paths()),()=>Admin,()=>ScopeCurrent,()=>true,new Clock(this));
            Assert.True(r.ReadyForServiceAcknowledgement);return Assert.IsType<string>(r.AppliedReceiptId);
        }
        public void Dispose()=>System.IO.Directory.Delete(folder,true);
    }
    [Fact]
    public void ResetServiceRequiresExactAcknowledgementBeforePublicPolicy()
    {
        using var f=new ResetServiceFixture();var s=f.Service();
        Assert.True(s.ReadOnlyAllowed());var c=f.Issue(s);Assert.False(s.ReadOnlyAllowed());Assert.Null(s.Current());
        Assert.True(s.TransportAllowed());var r=f.Apply(c);Assert.True(s.TransportAllowed());Assert.Null(s.Current());
        Assert.True(s.Acknowledge(c,r,()=>f.Admin));
        var pair=Assert.IsType<ResetPilotPolicies>(s.Current());Assert.True(pair.Teams.ResetInitiationEnabled);
        Assert.False(pair.Teams.TargetPolicy.UnlockEnabled);Assert.False(s.Acknowledge(c,r,()=>f.Admin));
    }
    [Fact]
    public void ResetServiceWrongActorCannotConsumeChallenge()
    {
        using var f=new ResetServiceFixture();var s=f.Service();var c=f.Issue(s);var r=f.Apply(c);
        Assert.False(s.Acknowledge(c,r,()=>ReadOperator));Assert.Equal(ResetServiceState.AwaitingAdministrator,s.State);
        Assert.True(s.Acknowledge(c,r,()=>f.Admin));
    }
    [Fact]
    public void ResetServiceWrongReceiptConsumesChallenge()
    {
        using var f=new ResetServiceFixture();var s=f.Service();var c=f.Issue(s);var r=f.Apply(c);
        Assert.False(s.Acknowledge(c,Guid.NewGuid().ToString("N"),()=>f.Admin));Assert.Equal(ResetServiceState.Revoked,s.State);
        Assert.False(s.Acknowledge(c,r,()=>f.Admin));Assert.Null(s.Current());
    }
    [Theory]
    [InlineData("scope")]
    [InlineData("storage")]
    [InlineData("stop")]
    [InlineData("child")]
    [InlineData("expiry")]
    public void ResetServiceRevocationIsSticky(string mode)
    {
        using var f=new ResetServiceFixture();var s=f.Service();var c=f.Issue(s);var r=f.Apply(c);
        Assert.True(s.Acknowledge(c,r,()=>f.Admin));
        switch(mode)
        {
            case "scope":f.ScopeCurrent=false;break;
            case "storage":f.Storage=false;break;
            case "stop":File.WriteAllBytes(f.MarkerPath,[1]);break;
            case "child":s.ChildLost();break;
            case "expiry":f.Time=Now.AddMinutes(30);break;
        }
        Assert.Null(s.Current());Assert.Equal(ResetServiceState.Revoked,s.State);
        f.ScopeCurrent=true;f.Storage=true;f.Time=Now;File.WriteAllBytes(f.MarkerPath,[0]);
        Assert.Null(s.Current());Assert.False(s.TransportAllowed());
    }
    [Fact]
    public void ResetServiceRejectsUnexpectedReleaseAndRestartAdoption()
    {
        using var f=new ResetServiceFixture();var s=f.Service();f.Issue(s);File.WriteAllBytes(f.MarkerPath,[0]);
        Assert.False(s.TransportAllowed());Assert.Null(s.Current());Assert.Equal(ResetServiceState.Revoked,s.State);
        var fresh=f.Service();Assert.Equal(ResetServiceState.RecoveryRequired,fresh.State);
        Assert.Null(fresh.TryIssue(f.Policy,()=>f.Admin));Assert.Null(fresh.Current());
    }
    [Fact]
    public void ResetServiceChallengeExpiresWithoutAcknowledgement()
    {
        using var f=new ResetServiceFixture();var s=f.Service();var c=f.Issue(s);var r=f.Apply(c);
        f.Time=c.ExpiresUtc;Assert.False(s.Acknowledge(c,r,()=>f.Admin));Assert.Null(s.Current());
    }
    [Fact]
    public void ResetServiceEmergencyFenceRevokesPendingChallenge()
    {
        using var f=new ResetServiceFixture();var s=f.Service();f.Issue(s);
        f.Ledger().RecordEmergencyDisable(()=>Operator,()=>true,()=>true,Now);
        Assert.False(s.TransportAllowed());Assert.Equal(ResetServiceState.Revoked,s.State);
    }
    [Fact]
    public void ResetServiceCorruptMarkerAfterPreparationNeverPreservesTransport()
    {
        using var f=new ResetServiceFixture();var s=f.Service();var c=f.Issue(s);
        f.Ledger().RecordResetActivation(c.Binding,c.EmergencyFence,c.AdministratorSid,"PREPARED",()=>f.Admin,()=>true,()=>true,Now);
        File.WriteAllBytes(f.MarkerPath,[2]);Assert.False(s.TransportAllowed());Assert.Null(s.Current());
    }

    [Theory]
    [InlineData("success")]
    [InlineData("wrongActor")]
    [InlineData("wrongFence")]
    [InlineData("wrongBinding")]
    [InlineData("expired")]
    [InlineData("lostAck")]
    [InlineData("applyThrows")]
    [InlineData("stopFails")]
    [InlineData("revoked")]
    public async Task ResetClientOrchestrationNeverRetries(string mode)
    {
        var p=ParseReset(ResetRecord());
        var c=new ResetServiceChallenge(Guid.NewGuid(),p.BindActivation(Guid.NewGuid()),0,Operator,Now.AddMinutes(1));
        c=mode switch
        {
            "wrongActor"=>c with{AdministratorSid=ReadOperator},
            "wrongFence"=>c with{EmergencyFence=1},
            "wrongBinding"=>c with{Binding=c.Binding with{Revision=c.Binding.Revision+1}},
            "expired"=>c with{ExpiresUtc=Now},
            _=>c
        };
        int issues=0,applies=0,acks=0,stops=0;
        bool current=true;
        var r=await TeamsADBot.Core.Management.LocalResetActivationClient.ExecuteAsync(p,new ResetClientClock(),
            ()=>current,()=>Operator,()=>0,
            _=>{issues++;return Task.FromResult(c);},
            (_,guard)=>{
                applies++;Assert.True(guard());
                if(mode=="applyThrows")throw new IOException("fixture");
                if(mode=="revoked")current=false;
                return new ResetActivationResult(true,false,Guid.NewGuid().ToString("N"),null);
            },
            (_,_,_)=>{acks++;return Task.FromResult(mode is not ("lostAck" or "stopFails"));},
            ()=>{stops++;return mode!="stopFails";});
        bool invalid=mode is "wrongActor" or "wrongFence" or "wrongBinding" or "expired";
        Assert.Equal(1,issues);Assert.Equal(invalid?0:1,applies);
        Assert.Equal(mode is "success" or "lostAck" or "stopFails"?1:0,acks);
        Assert.Equal(invalid||mode=="success"?0:1,stops);
        Assert.Equal(mode=="success",r.Acknowledged);
        Assert.Equal(!invalid&&mode is not ("success" or "stopFails"),r.StopConfirmed);
        Assert.Equal(mode=="stopFails",r.RecoveryRequired);
    }
    private sealed class ResetClientClock:TimeProvider
    {public override DateTimeOffset GetUtcNow()=>Now;}

}
