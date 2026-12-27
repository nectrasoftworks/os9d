/*
 * os9d PowerPC Resources
 *
 * Faceless background-only daemon (BGOnly) with a lean static partition:
 *   256 KB preferred / 192 KB minimum (vs AppleBridge's 1.5 MB - 12 MB).
 * No windows, no menus, no icons, no screenshot/PICT/GIF buffers.
 */

#include "Types.r"
#include "Processes.r"
#include "CodeFragments.r"

resource 'cfrg' (0) {
    {
        kPowerPCCFragArch, kIsCompleteCFrag, kNoVersionNum, kNoVersionNum,
        65536, kNoAppSubFolder,
        kApplicationCFrag, kDataForkCFragLocator, kZeroOffset, kCFragGoesToEOF,
        "os9d"
    }
};

resource 'SIZE' (-1) {
    reserved,
    acceptSuspendResumeEvents,
    reserved,
    canBackground,
    doesActivateOnFGSwitch,
    backgroundAndForeground,
    dontGetFrontClicks,
    ignoreChildDiedEvents,
    is32BitCompatible,
    isHighLevelEventAware,      /* Required for Apple Events (ToolServer replies) */
    localAndRemoteHLEvents,
    notStationeryAware,
    reserved,
    reserved,
    reserved,
    reserved,
    512 * 1024,                 /* preferred: 512 KB (still 25x smaller than AppleBridge's 12.6 MB!) */
    256 * 1024                  /* minimum:   256 KB */
};

resource 'SIZE' (0) {
    reserved,
    acceptSuspendResumeEvents,
    reserved,
    canBackground,
    doesActivateOnFGSwitch,
    backgroundAndForeground,
    dontGetFrontClicks,
    ignoreChildDiedEvents,
    is32BitCompatible,
    isHighLevelEventAware,
    localAndRemoteHLEvents,
    notStationeryAware,
    reserved,
    reserved,
    reserved,
    reserved,
    512 * 1024,
    256 * 1024
};
