using TeamsADBot.Core.Configuration;

namespace TeamsADBot.App.Hosting;

// Shared by both native activation adapters. Static lifetime deliberately
// prevents construction of a second gate, even in the same mode.
// The installed runtime must explicitly choose its adapter at startup.
internal static class WindowsServiceWriteMode
{
    private static readonly ServiceWriteModeLatch Latch=new();
    internal static void Claim(ServiceWriteMode mode)
    {
        if(!Latch.TryClaim(mode))throw new InvalidOperationException("SERVICE_WRITE_MODE_ALREADY_CLAIMED");
    }
}
