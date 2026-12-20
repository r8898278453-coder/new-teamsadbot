using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Management;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class LocalResetManagerCommandsTests
{
    private const string Sid="S-1-5-21-1-2-3-1101",Other="S-1-5-21-1-2-3-1102",Service="S-1-5-21-1-2-3-1103";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private readonly ResetServiceChallenge challenge=new(Guid.NewGuid(),new(Guid.NewGuid(),4,new string('A',64),
        new string('B',64),new string('C',64),new(Guid.NewGuid(),Guid.NewGuid(),Service,new string('D',64),
        Guid.NewGuid(),new string('E',64)),Guid.NewGuid(),Now,Now.AddMinutes(30)),0,Sid,Now.AddMinutes(2));
    private readonly string receipt=Guid.NewGuid().ToString("N");
    private int issued,acked,revoked;
    private LocalResetManagerCommands Commands()=>new(
        admin=>{Assert.Equal(Sid,admin());issued++;return challenge;},
        (c,r,admin)=>{Assert.Equal(challenge,c);Assert.Equal(receipt,r);Assert.Equal(Sid,admin());acked++;return true;},
        ()=>revoked++);
    private static MemoryStream Request(byte[] b){var s=new MemoryStream();s.Write(b);s.Position=0;return s;}
    private static Task Serve(Stream s,LocalResetManagerCommands? reset,Func<LocalManagerPeer?>? peer=null,
        Func<string,LocalManagerRole?>? role=null,LocalUnlockManagerCommands? unlock=null)=>
        LocalManagerProtocol.ServeOverviewOnceAsync(s,peer??(()=>new(Sid,true)),
            role??(_=>LocalManagerRole.Administrator),()=>throw new InvalidOperationException("No overview"),default,unlock,reset);

    [Fact]
    public async Task FixedIssueAndAcknowledgementAcrossConnections()
    {
        var c=Commands();using var s=Request(LocalResetManagerCommands.IssueRequest());await Serve(s,c);
        var b=s.ToArray();Assert.Equal(152,b.Length);Assert.Equal(1,issued);
        Assert.Equal(challenge.ChallengeId,new Guid(b.AsSpan(16,16)));
        Assert.Equal(challenge.Binding.ServiceInstance,new Guid(b.AsSpan(32,16)));
        using var a=Request(LocalResetManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));await Serve(a,c);
        Assert.True(LocalResetManagerCommands.IsAcknowledged(a.ToArray().AsSpan(40)));Assert.Equal(1,acked);
        using var replay=Request(LocalResetManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(replay,c));Assert.Equal(1,acked);
    }
    [Theory]
    [InlineData(false,true)]
    [InlineData(true,false)]
    [InlineData(false,false)]
    public async Task ViewerOrNonElevatedAdminCannotIssue(bool elevated,bool admin)
    {
        using var s=Request(LocalResetManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(s,Commands(),()=>new(Sid,elevated),
            _=>admin?LocalManagerRole.Administrator:LocalManagerRole.Viewer));
        Assert.Equal(0,issued);
    }
    [Fact]
    public async Task DefaultAndUnlockOnlyHandlersRejectReset()
    {
        using var a=Request(LocalResetManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<InvalidDataException>(()=>Serve(a,null));
        using var b=Request(LocalResetManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<InvalidDataException>(()=>Serve(b,null,unlock:new(_=>null,(_,_,_)=>false,()=>{})));
    }
    [Fact]
    public async Task ConflictingWriteModesRejected()
    {
        using var s=Request(LocalResetManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<InvalidOperationException>(()=>Serve(s,Commands(),unlock:new(_=>null,(_,_,_)=>false,()=>{})));
        Assert.Equal(0,issued);
    }
    [Fact]
    public async Task DifferentAdminCannotConsumeChallenge()
    {
        var c=Commands();using var s=Request(LocalResetManagerCommands.IssueRequest());await Serve(s,c);
        using var a=Request(LocalResetManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(a,c,()=>new(Other,true)));Assert.Equal(0,acked);
        using var b=Request(LocalResetManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));await Serve(b,c);
        Assert.Equal(1,acked);
    }
    [Fact]
    public async Task TruncatedAndWrongChallengeCannotCallHandler()
    {
        var c=Commands();using var s=Request(LocalResetManagerCommands.IssueRequest());await Serve(s,c);
        using var a=Request(LocalResetManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt)[..25]);
        await Assert.ThrowsAsync<EndOfStreamException>(()=>Serve(a,c));
        using var b=Request(LocalResetManagerCommands.AcknowledgeRequest(Guid.NewGuid(),receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(b,c));Assert.Equal(0,acked);
    }
    [Fact]
    public async Task AuthorityLossAfterIssueRevokes()
    {
        bool active=true;var c=new LocalResetManagerCommands(_=>{active=false;return challenge;},(_,_,_)=>false,()=>revoked++);
        using var s=Request(LocalResetManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(s,c,()=>active?new(Sid,true):null));
        Assert.Equal(1,revoked);
    }
    [Fact]
    public async Task AuthorityLossAfterAckRevokes()
    {
        bool active=true;var c=new LocalResetManagerCommands(_=>challenge,(_,_,_)=>{active=false;return true;},()=>revoked++);
        using var s=Request(LocalResetManagerCommands.IssueRequest());await Serve(s,c);
        using var a=Request(LocalResetManagerCommands.AcknowledgeRequest(challenge.ChallengeId,receipt));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(()=>Serve(a,c,()=>active?new(Sid,true):null));
        Assert.Equal(1,revoked);
    }
    [Fact]
    public async Task ThrowingIssueCallbackRevokes()
    {
        var c=new LocalResetManagerCommands(_=>throw new IOException("fixture"),(_,_,_)=>false,()=>revoked++);
        using var s=Request(LocalResetManagerCommands.IssueRequest());
        await Assert.ThrowsAsync<IOException>(()=>Serve(s,c));Assert.Equal(1,revoked);
    }
}
