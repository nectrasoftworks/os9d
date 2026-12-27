/*
 * os9d - Fully non-blocking OpenTransport TCP client (outbound to host)
 *
 * Design rules:
 *   - Never block in OTConnect, OTRcv, or OTSnd.
 *   - Always set TCP_NODELAY = 1; leave XTI_RCVBUF/SNDBUF at native OT defaults
 *     (64 KB triggers stalls on Mac OS 9 OT + QEMU SLIRP).
 *   - Bounded connect timeout and exponential reconnect backoff.
 *   - Zero heap allocations after InitOpenTransport().
 */

#include "transport.h"
#include "config.h"

#include <OpenTransport.h>
#include <OpenTptInternet.h>
#include <Events.h>

extern void os9d_log(const char *msg);

static void log_err(const char *label, long code)
{
    char buf[48], num[16];
    int  i = 0, j = 0;
    Boolean neg = false;
    while (label[j] && i < 28) buf[i++] = label[j++];
    buf[i++] = '=';
    if (code < 0) { neg = true; code = -code; }
    if (code == 0) {
        num[0] = '0';
        j = 1;
    } else {
        j = 0;
        while (code > 0 && j < 14) {
            num[j++] = (char)('0' + (code % 10));
            code /= 10;
        }
    }
    if (neg) buf[i++] = '-';
    while (j > 0) buf[i++] = num[--j];
    buf[i] = '\0';
    os9d_log(buf);
}

static Boolean     gOTReady     = false;
static EndpointRef gEp          = kOTInvalidEndpointRef;
static NetState    gState       = NET_IDLE;
static uint32_t    gHostIP      = OS9D_DEFAULT_HOST_IP;
static uint16_t    gPort        = OS9D_DEFAULT_PORT;
static uint32_t    gStateTick   = 0;
static uint32_t    gRetryTicks  = OS9D_RETRY_MIN_TICKS;

static void set_nodelay(EndpointRef ep)
{
    struct {
        TOption hdr;
        UInt32  val;
    } optReq, optRet;
    TOptMgmt req, ret;

    OTMemzero(&optReq, sizeof(optReq));
    OTMemzero(&optRet, sizeof(optRet));
    optReq.hdr.len    = kOTFourByteOptionSize;
    optReq.hdr.level  = INET_TCP;
    optReq.hdr.name   = TCP_NODELAY;
    optReq.hdr.status = 0;
    optReq.val        = 1UL;

    req.opt.buf    = (UInt8 *)&optReq;
    req.opt.len    = sizeof(optReq);
    req.opt.maxlen = sizeof(optReq);
    req.flags      = T_NEGOTIATE;

    ret.opt.buf    = (UInt8 *)&optRet;
    ret.opt.len    = 0;
    ret.opt.maxlen = sizeof(optRet);
    ret.flags      = 0;

    (void)OTOptionManagement(ep, &req, &ret);
}

static void close_ep(void)
{
    if (gEp != kOTInvalidEndpointRef) {
        (void)OTCloseProvider(gEp);
        gEp = kOTInvalidEndpointRef;
    }
}

static void schedule_retry(void)
{
    close_ep();
    gState = NET_WAIT_RETRY;
    gStateTick = (uint32_t)TickCount();
    /* Exponential backoff capped at OS9D_RETRY_MAX_TICKS */
    if (gRetryTicks < OS9D_RETRY_MAX_TICKS) {
        uint32_t next = gRetryTicks * 2;
        gRetryTicks = (next > OS9D_RETRY_MAX_TICKS) ? OS9D_RETRY_MAX_TICKS : next;
    }
}

static void begin_connect(void)
{
    OSStatus    err;
    InetAddress addr, localAddr;
    TBind       bindReq;
    TCall       sndCall;

    OTConfigurationRef cfg = OTCreateConfiguration(kTCPName);
    if (cfg == NULL) {
        os9d_log("OTCfg=NULL");
        schedule_retry();
        return;
    }
    /* Note: OTOpenEndpoint always consumes/disposes cfg, even on error. */
    gEp = OTOpenEndpoint(cfg, 0, NULL, &err);
    log_err("OTOpen", (long)err);
    if (err != noErr || gEp == kOTInvalidEndpointRef) {
        gEp = kOTInvalidEndpointRef;
        schedule_retry();
        return;
    }

    (void)OTSetSynchronous(gEp);
    (void)OTSetBlocking(gEp);

    /* Bind first (required by Classic Mac OS 9 OT before option negotiation). */
    OTMemzero(&localAddr, sizeof(localAddr));
    OTInitInetAddress(&localAddr, 0, kOTAnyInetAddress);
    OTMemzero(&bindReq, sizeof(bindReq));
    bindReq.addr.buf    = (UInt8 *)&localAddr;
    bindReq.addr.len    = sizeof(localAddr);
    bindReq.addr.maxlen = sizeof(localAddr);
    bindReq.qlen        = 0;

    err = OTBind(gEp, &bindReq, NULL);
    log_err("OTBind", (long)err);
    if (err != noErr) {
        schedule_retry();
        return;
    }

    set_nodelay(gEp);

    /* Switch to non-blocking before initiating TCP connect */
    (void)OTSetNonBlocking(gEp);

    OTMemzero(&addr, sizeof(addr));
    OTInitInetAddress(&addr, gPort, (InetHost)gHostIP);
    OTMemzero(&sndCall, sizeof(sndCall));
    sndCall.addr.buf = (UInt8 *)&addr;
    sndCall.addr.len = sizeof(addr);

    err = OTConnect(gEp, &sndCall, NULL);
    log_err("OTConnect", (long)err);
    if (err == noErr) {
        (void)OTSetBlocking(gEp);
        set_nodelay(gEp);
        (void)OTSetNonBlocking(gEp);
        gState = NET_CONNECTED;
        gRetryTicks = OS9D_RETRY_MIN_TICKS;
        return;
    }
    if (err == kOTNoDataErr) {
        gState = NET_CONNECTING;
        gStateTick = (uint32_t)TickCount();
        return;
    }

    schedule_retry();
}

static void drain_look(void)
{
    OTResult look;
    if (gEp == kOTInvalidEndpointRef) {
        return;
    }
    look = OTLook(gEp);
    if (look < 0) {
        schedule_retry();
        return;
    }
    switch (look) {
    case T_DISCONNECT:
        (void)OTRcvDisconnect(gEp, NULL);
        schedule_retry();
        break;
    case T_ORDREL:
        (void)OTRcvOrderlyDisconnect(gEp);
        (void)OTSndOrderlyDisconnect(gEp);
        schedule_retry();
        break;
    case T_CONNECT:
        if (OTRcvConnect(gEp, NULL) == noErr) {
            (void)OTSetBlocking(gEp);
            set_nodelay(gEp);
            (void)OTSetNonBlocking(gEp);
            gState = NET_CONNECTED;
            gRetryTicks = OS9D_RETRY_MIN_TICKS;
            os9d_log("CONNECTED");
        }
        break;
    default:
        /* T_DATA, T_GODATA, kOTNoError, etc. */
        break;
    }
}

OSStatus net_init(uint32_t host_ip, uint16_t port)
{
    OSStatus err;
    gHostIP = host_ip;
    gPort = port;
    gRetryTicks = OS9D_RETRY_MIN_TICKS;

    if (!gOTReady) {
        err = InitOpenTransport();
        if (err != noErr) {
            return err;
        }
        gOTReady = true;
    }

    gState = NET_IDLE;
    gStateTick = (uint32_t)TickCount();
    return noErr;
}

void net_shutdown(void)
{
    if (gEp != kOTInvalidEndpointRef) {
        (void)OTSndOrderlyDisconnect(gEp);
        close_ep();
    }
    if (gOTReady) {
        CloseOpenTransport();
        gOTReady = false;
    }
    gState = NET_IDLE;
}

NetState net_state(void)
{
    return gState;
}

void net_drop(void)
{
    if (gState != NET_WAIT_RETRY && gState != NET_IDLE) {
        schedule_retry();
    }
}

NetState net_poll(void)
{
    uint32_t now = (uint32_t)TickCount();

    switch (gState) {
    case NET_IDLE:
        begin_connect();
        break;

    case NET_WAIT_RETRY:
        if ((now - gStateTick) >= gRetryTicks) {
            begin_connect();
        }
        break;

    case NET_CONNECTING:
        drain_look();
        if (gState == NET_CONNECTING && (now - gStateTick) >= OS9D_CONNECT_TIMEOUT) {
            schedule_retry();
        }
        break;

    case NET_CONNECTED:
        /* Disconnect events are caught cleanly via kOTLookErr on OTRcv/OTSnd
         * during active bursts; only probe OTLook here if idle. */
        if (OTLook(gEp) == T_DISCONNECT || OTLook(gEp) == T_ORDREL) {
            drain_look();
        }
        break;
    }

    return gState;
}

int32_t net_recv(uint8_t *buf, uint32_t max_len)
{
    OTFlags  flags = 0;
    OTResult res;

    if (gState != NET_CONNECTED || gEp == kOTInvalidEndpointRef) {
        return -1;
    }

    res = OTRcv(gEp, buf, (OTByteCount)max_len, &flags);
    if (res > 0) {
        return (int32_t)res;
    }
    if (res == kOTNoDataErr) {
        return 0;
    }
    if (res == kOTLookErr) {
        drain_look();
        return (gState == NET_CONNECTED) ? 0 : -1;
    }
    schedule_retry();
    return -1;
}

int32_t net_send(const uint8_t *buf, uint32_t len)
{
    OTResult res;

    if (gState != NET_CONNECTED || gEp == kOTInvalidEndpointRef) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    res = OTSnd(gEp, (void *)buf, (OTByteCount)len, 0);
    if (res > 0) {
        return (int32_t)res;
    }
    if (res == kOTFlowErr) {
        return 0;
    }
    if (res == kOTLookErr) {
        drain_look();
        return (gState == NET_CONNECTED) ? 0 : -1;
    }
    schedule_retry();
    return -1;
}
