using System.Buffers.Binary;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Handover;

namespace TeamsADBot.Core.Management;

// TAB1 method 4 issue (8 bytes); method 5 ack (40 bytes).
// TAR3 challenge response 144 bytes: header, challenge/instance/approval
// GUIDs, revision, expiry UTC ticks, emergency fence, approval digest and
// key-ring binding digest. No caller identity or approval bytes on wire.
// Client reconstructs binding only from its independently reviewed policy.
public sealed class LocalResetManagerCommands
{
    public const int ChallengeResponseSize=144,AcknowledgeResponseSize=8;
    private readonly object sync=new();
    private readonly Func<Func<string?>,ResetServiceChallenge?> issue;
    private readonly Func<ResetServiceChallenge,string,Func<string?>,bool> acknowledge;
    private readonly Action revoke;
    private ResetServiceChallenge? pending;
    private bool consumed;
    public LocalResetManagerCommands(Func<Func<string?>,ResetServiceChallenge?> issue,
        Func<ResetServiceChallenge,string,Func<string?>,bool> acknowledge,Action revoke)
    {
        this.issue=issue??throw new ArgumentNullException(nameof(issue));
        this.acknowledge=acknowledge??throw new ArgumentNullException(nameof(acknowledge));
        this.revoke=revoke??throw new ArgumentNullException(nameof(revoke));
    }
    internal async Task ServeAsync(Stream stream,byte method,Func<LocalManagerPeer?> admin,CancellationToken ct)
    {
        if(method is not (4 or 5))throw new InvalidDataException("RESET_IPC_METHOD");
        ct.ThrowIfCancellationRequested();
        var actor=admin()??throw new UnauthorizedAccessException("RESET_IPC_DENIED");
        string? Current()=>!ct.IsCancellationRequested&&admin()==actor?actor.Sid:null;
        var body=new byte[32];
        if(method==5)await stream.ReadExactlyAsync(body.AsMemory(),ct).ConfigureAwait(false);
        bool changed=false;
        try
        {
            byte[] response;
            lock(sync)
            {
                if(Current()!=actor.Sid)throw new UnauthorizedAccessException("RESET_IPC_DENIED");
                if(method==4)
                {
                    if(pending is not null||consumed)throw new InvalidOperationException("RESET_IPC_CHALLENGE_UNAVAILABLE");
                    // A callback that transitions then throws must also revoke.
                    changed=true;
                    pending=issue(Current)??throw new InvalidOperationException("RESET_IPC_CHALLENGE_DENIED");
                    if(pending.AdministratorSid!=actor.Sid)throw new UnauthorizedAccessException("RESET_IPC_ACTOR");
                    response=EncodeChallenge(pending);
                }
                else
                {
                    var id=new Guid(body.AsSpan(0,16));var receipt=new Guid(body.AsSpan(16,16));
                    if(pending is null||consumed||pending.AdministratorSid!=actor.Sid||
                        id!=pending.ChallengeId||receipt==Guid.Empty)
                        throw new UnauthorizedAccessException("RESET_IPC_ACK_DENIED");
                    consumed=true;changed=true;
                    if(!acknowledge(pending,receipt.ToString("N"),Current))
                        throw new UnauthorizedAccessException("RESET_IPC_ACK_DENIED");
                    response=new byte[8];"TAR3"u8.CopyTo(response);response[4]=5;response[5]=1;
                }
                if(Current()!=actor.Sid)throw new UnauthorizedAccessException("RESET_IPC_AUTH_CHANGED");
            }
            await stream.WriteAsync(response.AsMemory(),ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
            if(Current()!=actor.Sid)throw new UnauthorizedAccessException("RESET_IPC_AUTH_CHANGED");
        }
        catch
        {
            if(changed){lock(sync){consumed=true;revoke();}}
            throw;
        }
    }
    private static byte[] EncodeChallenge(ResetServiceChallenge c)
    {
        var b=c.Binding;var r=new byte[ChallengeResponseSize];
        "TAR3"u8.CopyTo(r);r[4]=4;r[5]=1;
        c.ChallengeId.TryWriteBytes(r.AsSpan(8,16));b.ServiceInstance.TryWriteBytes(r.AsSpan(24,16));
        b.ApprovalId.TryWriteBytes(r.AsSpan(40,16));
        BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(56,8),b.Revision);
        BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(64,8),c.ExpiresUtc.UtcDateTime.Ticks);
        BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(72,8),c.EmergencyFence);
        Convert.FromHexString(b.ApprovalSha256).CopyTo(r,80);
        Convert.FromHexString(b.KeyRing.Digest()).CopyTo(r,112);
        return r;
    }
    // expectedAdminSid and expectedFence are independently verified local
    // observations, not values from the response. Native transport must pin
    // the SCM process, ACL, peer role and exact current scope before/after.
    public static ResetServiceChallenge ParseChallenge(ReadOnlySpan<byte> bytes,ResetPilotPolicy approved,
        string expectedAdminSid,long expectedFence,DateTimeOffset now)
    {
        if(bytes.Length!=ChallengeResponseSize||!bytes[..4].SequenceEqual("TAR3"u8)||
            bytes[4]!=4||bytes[5]!=1||bytes[6]!=0||bytes[7]!=0)throw new InvalidDataException("RESET_IPC_RESPONSE");
        var id=new Guid(bytes.Slice(8,16));var instance=new Guid(bytes.Slice(24,16));
        var approval=new Guid(bytes.Slice(40,16));var binding=approved.BindActivation(instance);
        long revision=BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(56,8));
        long fence=BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(72,8));
        DateTimeOffset expiry;
        try{expiry=new DateTimeOffset(BinaryPrimitives.ReadInt64LittleEndian(bytes.Slice(64,8)),TimeSpan.Zero);}
        catch(ArgumentOutOfRangeException){throw new InvalidDataException("RESET_IPC_RESPONSE");}
        if(id==Guid.Empty||instance==Guid.Empty||approval!=approved.ApprovalId||revision!=approved.Revision||
            expectedFence<0||fence!=expectedFence||string.IsNullOrWhiteSpace(expectedAdminSid)||
            expectedAdminSid==binding.KeyRing.ServiceSid||
            Convert.ToHexString(bytes.Slice(80,32))!=approved.ApprovalSha256||
            Convert.ToHexString(bytes.Slice(112,32))!=binding.KeyRing.Digest()||
            now<approved.IssuedUtc||expiry<=now||expiry>now.AddMinutes(2)||expiry>approved.ExpiresUtc)
            throw new InvalidDataException("RESET_IPC_RESPONSE");
        return new(id,binding,fence,expectedAdminSid,expiry);
    }
    public static byte[] IssueRequest()=>[(byte)'T',(byte)'A',(byte)'B',(byte)'1',4,0,0,0];
    public static byte[] AcknowledgeRequest(Guid challenge,string receipt)
    {
        if(challenge==Guid.Empty||!Guid.TryParseExact(receipt,"N",out var id)||id==Guid.Empty)
            throw new ArgumentException("RESET_IPC_ACK_INVALID");
        var b=new byte[40];"TAB1"u8.CopyTo(b);b[4]=5;
        challenge.TryWriteBytes(b.AsSpan(8,16));id.TryWriteBytes(b.AsSpan(24,16));return b;
    }
    public static bool IsAcknowledged(ReadOnlySpan<byte> r)=>r.Length==8&&r[..4].SequenceEqual("TAR3"u8)&&
        r[4]==5&&r[5]==1&&r[6]==0&&r[7]==0;
}
