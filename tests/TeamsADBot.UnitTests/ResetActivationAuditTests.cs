using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Handover;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class ResetActivationAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-reset-activation-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string Admin="S-1-5-21-1-2-3-1001",Service="S-1-5-21-1-2-3-1002",Other="S-1-5-21-1-2-3-1003";
    private readonly BrowserKeyRingBinding keyRing=new(Guid.NewGuid(),Guid.NewGuid(),Service,new string('A',64),Guid.NewGuid(),new string('B',64));
    private bool storage=true,approved=true,marker=true;
    private string actor=Admin;
    private OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>storage);
    public ResetActivationAuditTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
    }
    private ResetPilotBinding Bind(long revision=4)=>new(Guid.NewGuid(),revision,new string('C',64),new string('D',64),
        new string('E',64),keyRing,Guid.NewGuid(),Now,Now.AddMinutes(30));
    private void KeyRing(OperationLedger l)
    {
        l.RecordBrowserKeyRingProvisioning(keyRing,"PREPARED",()=>Admin,()=>true,Now);
        l.RecordBrowserKeyRingProvisioning(keyRing,"APPLIED",()=>Admin,()=>true,Now);
    }
    private string Record(OperationLedger l,ResetPilotBinding b,string outcome,long fence=0)=>
        l.RecordResetActivation(b,fence,Admin,outcome,()=>actor,()=>approved,()=>marker,Now);
    private bool Current(OperationLedger l,ResetPilotBinding b,string receipt,long fence=0)=>
        l.IsCurrentResetActivation(b,fence,Admin,receipt,Now);
    private string Apply(OperationLedger l,ResetPilotBinding b)
    {Record(l,b,"PREPARED");return Record(l,b,"APPLIED");}
    private void Unlock(OperationLedger l,UnlockActivationBinding b,string outcome)=>
        l.RecordUnlockActivation(b,outcome,()=>Admin,()=>true,()=>true,Now);
    private static UnlockActivationBinding UnlockBinding(long revision=3)=>new(Guid.NewGuid(),revision,new string('F',64),
        new string('D',64),new string('E',64),Guid.NewGuid(),Now,Now.AddMinutes(30));

    [Fact]
    public void ExactPreparedAppliedPairAndAcknowledgingAdminRequired()
    {
        var l=Ledger();KeyRing(l);var b=Bind();
        string prepared=Record(l,b,"PREPARED");Assert.False(Current(l,b,prepared));
        string applied=Record(l,b,"APPLIED");Assert.True(Current(Ledger(),b,applied));
        Assert.False(Current(l,b,prepared));Assert.False(Current(l,b,Guid.NewGuid().ToString("N")));
        Assert.False(l.IsCurrentResetActivation(b,0,Other,applied,Now));
        Assert.False(Current(l,b with{ServiceInstance=Guid.NewGuid()},applied));
        Assert.False(l.IsCurrentResetActivation(b,0,Admin,applied,Now.AddMinutes(30)));
    }
    [Fact]
    public void MissingKeyRingReceiptOrMarkerOrApprovalDeniesPrepare()
    {
        var l=Ledger();var b=Bind();
        Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"PREPARED"));KeyRing(l);
        marker=false;Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"PREPARED"));
        marker=true;approved=false;Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"PREPARED"));
    }
    [Fact]
    public void ChangedAdministratorCannotApply()
    {
        var l=Ledger();KeyRing(l);var b=Bind();Record(l,b,"PREPARED");
        actor=Other;Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"APPLIED"));
    }
    [Fact]
    public void EmergencyAfterChallengeBeforePrepareDenies()
    {
        var l=Ledger();KeyRing(l);var b=Bind();
        l.RecordEmergencyDisable(()=>Admin,()=>true,()=>true,Now);
        Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"PREPARED"));
        Assert.NotEqual(0L,l.UnlockEmergencyFence());
    }
    [Fact]
    public void EmergencyBetweenPrepareAndApplyDenies()
    {
        var l=Ledger();KeyRing(l);var b=Bind();Record(l,b,"PREPARED");
        l.RecordEmergencyDisable(()=>Admin,()=>true,()=>true,Now);
        Assert.Throws<UnauthorizedAccessException>(()=>Record(l,b,"APPLIED"));
    }
    [Theory]
    [InlineData("BLOCKED")]
    [InlineData("OUTCOME_UNKNOWN")]
    public void TerminalReceiptInvalidatesApplied(string outcome)
    {
        var l=Ledger();KeyRing(l);var b=Bind();string applied=Apply(l,b);
        Record(l,b,outcome);Assert.False(Current(l,b,applied));
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"APPLIED"));
    }
    [Fact]
    public void ResetFencesOutOlderUnlockAndUnlockCannotRollRevisionBack()
    {
        var l=Ledger();KeyRing(l);var u=UnlockBinding();Unlock(l,u,"PREPARED");Unlock(l,u,"APPLIED");
        Assert.True(l.IsCurrentUnlockActivation(u,Now));
        var b=Bind();Record(l,b,"PREPARED");
        Assert.False(l.IsCurrentUnlockActivation(u,Now));Assert.False(l.HasCurrentUnlockPreparation(u,Now));
        Assert.Throws<InvalidOperationException>(()=>Unlock(l,UnlockBinding(4),"PREPARED"));
        string applied=Record(l,b,"APPLIED");Assert.True(Current(l,b,applied));
    }
    [Fact]
    public void NewerUnlockIntentInvalidatesResetAndLowerResetCannotApply()
    {
        var l=Ledger();KeyRing(l);var b=Bind();string applied=Apply(l,b);
        var u=UnlockBinding(5);Unlock(l,u,"PREPARED");Assert.False(Current(l,b,applied));
        Assert.Throws<InvalidOperationException>(()=>Record(l,Bind(5) with{ApprovalSha256=new string('9',64)},"PREPARED"));
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"APPLIED"));
    }
    [Theory]
    [InlineData("READ_ONLY_CONFIG")]
    [InlineData("REPAIR")]
    [InlineData("STOP")]
    public void LaterMaintenanceInvalidatesReset(string action)
    {
        var l=Ledger();KeyRing(l);var b=Bind();string applied=Apply(l,b);
        l.RecordManagerChange(Guid.NewGuid(),action,"PREPARED",action=="READ_ONLY_CONFIG"?new string('D',64):null,
            action=="READ_ONLY_CONFIG"?new string('9',64):null,()=>Admin,()=>true,Now);
        Assert.False(Current(l,b,applied));
    }
    [Fact]
    public void NewKeyRingIntentAndStorageLossDenyCurrent()
    {
        var l=Ledger();KeyRing(l);var b=Bind();string applied=Apply(l,b);
        storage=false;Assert.False(Current(l,b,applied));storage=true;
        l.RecordBrowserKeyRingProvisioning(keyRing with{ProvisioningId=Guid.NewGuid()},"PREPARED",()=>Admin,()=>true,Now);
        Assert.False(Current(l,b,applied));
    }
    [Fact]
    public void ReplayAndChangedBindingCannotBeAcknowledged()
    {
        var l=Ledger();KeyRing(l);var b=Bind();string applied=Apply(l,b);
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"PREPARED"));
        Assert.Throws<InvalidOperationException>(()=>Record(l,b,"APPLIED"));
        Assert.False(Current(l,b with{Revision=5},applied));
        Assert.False(Current(l,b with{KeyRing=keyRing with{ApprovalSha256=new string('9',64)}},applied));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
