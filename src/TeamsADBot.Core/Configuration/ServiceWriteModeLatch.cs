namespace TeamsADBot.Core.Configuration;

// A process-lifetime construction fence, not an approval or write grant.
// No reset/release API: a failed construction or revoked pilot cannot
// silently switch to another write mode in the same service process.
public enum ServiceWriteMode { Unlock=1, Reset=2 }
public sealed class ServiceWriteModeLatch
{
    private int claimed;
    public ServiceWriteMode? Current
    {
        get
        {
            int value=System.Threading.Volatile.Read(ref claimed);
            return value==0?null:(ServiceWriteMode)value;
        }
    }
    public bool TryClaim(ServiceWriteMode mode)=>
        (mode==ServiceWriteMode.Unlock||mode==ServiceWriteMode.Reset)&&
        System.Threading.Interlocked.CompareExchange(ref claimed,(int)mode,0)==0;
}
