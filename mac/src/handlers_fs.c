/*
 * os9d - Zero-copy, fork-aware, checksummed filesystem handlers
 *
 * Optimizations:
 *   - ZERO-COPY TX: FSRead() and directory listing write directly into
 *     tx_payload_buf() (gTxBuf + 8). Eliminates 32 KB static buffer + memcpy.
 *   - ZERO-COPY RX: FSWrite() reads directly from the incoming frame payload.
 *   - 32 KB streaming chunks (halves FSRead/FSWrite/OT syscalls vs 16 KB).
 *   - Unrolled deferred-modulo Adler-32 integrity check on PUT and GET.
 *   - Enforced expected_len verification on PUT EOF.
 *   - OP_PUT_ABORT + 30 s inactivity timeout so stuck uploads never wedge.
 */

#include "handlers.h"
#include "proto.h"
#include "config.h"

#include <DateTimeUtils.h>
#include <Events.h>
#include <Files.h>
#include <Script.h>
#include <string.h>

typedef struct {
    Boolean  active;
    Boolean  sendCsum;
    short    refNum;
    uint16_t seq;
    uint8_t  flags;
    uint32_t adler;
} GetState;

typedef struct {
    Boolean  active;
    Boolean  useCsum;
    short    refNum;
    uint16_t seq;
    uint32_t expected;
    uint32_t written;
    uint32_t adler;
    uint32_t lastTick;
} PutState;

typedef struct {
    Boolean  active;
    Boolean  volumes;
    short    vRefNum;
    long     dirID;
    short    index;
    uint16_t seq;
} LsState;

typedef struct {
    Boolean  active;
    Boolean  inRsrc;
    short    srcRef;
    short    dstRef;
    uint16_t seq;
    FSSpec   srcSpec;
    FSSpec   dstSpec;
    uint32_t rsrcLen;
} CpState;

static GetState gGet;
static PutState gPut;
static LsState  gLs;
static CpState  gCp;

static Boolean same_pstr_ci(ConstStr255Param a, ConstStr255Param b)
{
    uint8_t i;
    if (a[0] != b[0]) return false;
    for (i = 1; i <= a[0]; i++) {
        uint8_t ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (uint8_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

static void cp_close(void)
{
    if (gCp.srcRef != 0) {
        (void)FSClose(gCp.srcRef);
        gCp.srcRef = 0;
    }
    if (gCp.dstRef != 0) {
        (void)FSClose(gCp.dstRef);
        gCp.dstRef = 0;
    }
    gCp.active = false;
}

static Boolean read_pstr(const uint8_t *buf, uint32_t len, uint32_t *off, Str255 out)
{
    uint8_t n;
    if (*off >= len) {
        return false;
    }
    n = buf[*off];
    (*off)++;
    if (*off + n > len) {
        return false;
    }
    out[0] = n;
    if (n > 0) {
        memcpy(&out[1], buf + *off, n);
    }
    *off += n;
    return true;
}

static OSErr get_catinfo(const FSSpec *spec, CInfoPBRec *pb)
{
    memset(pb, 0, sizeof(*pb));
    pb->hFileInfo.ioNamePtr   = (StringPtr)spec->name;
    pb->hFileInfo.ioVRefNum   = spec->vRefNum;
    pb->hFileInfo.ioDirID     = spec->parID;
    pb->hFileInfo.ioFDirIndex = 0;
    return PBGetCatInfoSync(pb);
}

void fs_reset(void)
{
    if (gGet.active) {
        (void)FSClose(gGet.refNum);
        gGet.active   = false;
        gGet.sendCsum = false;
    }
    if (gPut.active) {
        (void)FSClose(gPut.refNum);
        gPut.active = false;
    }
    if (gCp.active) {
        cp_close();
    }
    gLs.active = false;
}

Boolean fs_poll(void)
{
    /* Reclaim stalled half-sent PUT even if TCP connection stayed alive */
    if (gPut.active && ((uint32_t)TickCount() - gPut.lastTick) >= OS9D_PUT_TIMEOUT_TICKS) {
        uint16_t seq = gPut.seq;
        (void)FSClose(gPut.refNum);
        gPut.active = false;
        if (!tx_is_busy()) {
            tx_send_err(OP_PUT_DATA, seq, ERR_TIMEOUT, "put inactivity timeout");
        }
        return true;
    }

    if (tx_is_busy()) {
        return false;
    }

    /* Emit deferred 4-byte Adler-32 trailer frame for FLAG_CHECKSUM GET */
    if (gGet.sendCsum) {
        uint8_t *out = tx_payload_buf();
        wr_u32(out, gGet.adler);
        tx_commit(OP_GET, FLAG_RESP | FLAG_EOF | FLAG_CHECKSUM | (gGet.flags & FLAG_RSRC),
                  gGet.seq, 4);
        gGet.sendCsum = false;
        return true;
    }

    /* Zero-copy GET streaming: FSRead directly into gTxBuf + 8 */
    if (gGet.active) {
        uint8_t *dst   = tx_payload_buf();
        long     count = OS9D_MAX_PAYLOAD;
        OSErr    err   = FSRead(gGet.refNum, &count, dst);

        if (count > 0 && (err == noErr || err == eofErr)) {
            Boolean wantCsum = (gGet.flags & FLAG_CHECKSUM) != 0;
            uint8_t f = FLAG_RESP | (gGet.flags & FLAG_RSRC);

            if (wantCsum) {
                gGet.adler = adler32_update(gGet.adler, dst, (uint32_t)count);
            }
            if (err == eofErr) {
                (void)FSClose(gGet.refNum);
                gGet.active = false;
                if (wantCsum) {
                    f |= FLAG_MORE;
                    gGet.sendCsum = true;
                } else {
                    f |= FLAG_EOF;
                }
            } else {
                f |= FLAG_MORE;
            }
            tx_commit(OP_GET, f, gGet.seq, (uint32_t)count);
            return true;
        }
        if (err == eofErr) {
            (void)FSClose(gGet.refNum);
            gGet.active = false;
            if (gGet.flags & FLAG_CHECKSUM) {
                wr_u32(dst, gGet.adler);
                tx_commit(OP_GET, FLAG_RESP | FLAG_EOF | FLAG_CHECKSUM | (gGet.flags & FLAG_RSRC),
                          gGet.seq, 4);
            } else {
                tx_commit(OP_GET, FLAG_RESP | FLAG_EOF | (gGet.flags & FLAG_RSRC),
                          gGet.seq, 0);
            }
            return true;
        }
        (void)FSClose(gGet.refNum);
        gGet.active = false;
        tx_send_err(OP_GET, gGet.seq, (int32_t)err, "FSRead failed");
        return true;
    }

    /* Zero-copy LS streaming: batch entries directly into gTxBuf + 8 */
    if (gLs.active) {
        uint8_t *dst  = tx_payload_buf();
        uint32_t pos  = 0;
        Boolean  done = false;

        if (gLs.volumes) {
            HParamBlockRec hpb;
            Str63          vname;
            while (pos + 20 + 63 < OS9D_MAX_PAYLOAD) {
                OSErr err;
                memset(&hpb, 0, sizeof(hpb));
                vname[0] = 0;
                hpb.volumeParam.ioNamePtr  = vname;
                hpb.volumeParam.ioVolIndex = gLs.index++;
                err = PBHGetVInfoSync(&hpb);
                if (err == nsvErr) {
                    done = true;
                    break;
                }
                if (err != noErr) {
                    gLs.active = false;
                    tx_send_err(OP_LS, gLs.seq, (int32_t)err, "PBHGetVInfo failed");
                    return true;
                }
                dst[pos] = 1;
                wr_u32(dst + pos + 1,  (uint32_t)(hpb.volumeParam.ioVFrBlk * hpb.volumeParam.ioVAlBlkSiz));
                wr_u32(dst + pos + 5,  0);
                wr_u32(dst + pos + 9,  (uint32_t)'disk');
                wr_u32(dst + pos + 13, (uint32_t)'MACS');
                dst[pos + 17] = vname[0];
                if (vname[0] > 0) {
                    memcpy(dst + pos + 18, &vname[1], vname[0]);
                }
                pos += (uint32_t)(18 + vname[0]);
            }
        } else {
            CInfoPBRec pb;
            Str63      name;
            while (pos + 20 + 63 < OS9D_MAX_PAYLOAD) {
                OSErr    err;
                Boolean  isDir;
                uint32_t dlen = 0, rlen = 0, ftype = 0, fcreat = 0;

                memset(&pb, 0, sizeof(pb));
                name[0] = 0;
                pb.hFileInfo.ioNamePtr   = name;
                pb.hFileInfo.ioVRefNum   = gLs.vRefNum;
                pb.hFileInfo.ioDirID     = gLs.dirID;
                pb.hFileInfo.ioFDirIndex = gLs.index++;
                err = PBGetCatInfoSync(&pb);
                if (err == fnfErr) {
                    done = true;
                    break;
                }
                if (err != noErr) {
                    gLs.active = false;
                    tx_send_err(OP_LS, gLs.seq, (int32_t)err, "PBGetCatInfo failed");
                    return true;
                }

                isDir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
                if (!isDir) {
                    dlen   = (uint32_t)pb.hFileInfo.ioFlLgLen;
                    rlen   = (uint32_t)pb.hFileInfo.ioFlRLgLen;
                    ftype  = (uint32_t)pb.hFileInfo.ioFlFndrInfo.fdType;
                    fcreat = (uint32_t)pb.hFileInfo.ioFlFndrInfo.fdCreator;
                } else {
                    ftype  = (uint32_t)'fold';
                    fcreat = (uint32_t)'MACS';
                }

                dst[pos] = isDir ? 1 : 0;
                wr_u32(dst + pos + 1,  dlen);
                wr_u32(dst + pos + 5,  rlen);
                wr_u32(dst + pos + 9,  ftype);
                wr_u32(dst + pos + 13, fcreat);
                dst[pos + 17] = name[0];
                if (name[0] > 0) {
                    memcpy(dst + pos + 18, &name[1], name[0]);
                }
                pos += (uint32_t)(18 + name[0]);
            }
        }

        tx_commit(OP_LS, FLAG_RESP | (done ? FLAG_EOF : FLAG_MORE), gLs.seq, pos);
        if (done) {
            gLs.active = false;
        }
        return true;
    }

    /* Incremental fork-preserving CP using tx_payload_buf() as zero-extra-RAM scratch */
    if (gCp.active) {
        uint8_t *buf   = tx_payload_buf();
        long     count = OS9D_MAX_PAYLOAD;
        OSErr    rerr  = FSRead(gCp.srcRef, &count, buf);

        if (count > 0 && (rerr == noErr || rerr == eofErr)) {
            long  wcount = count;
            OSErr werr   = FSWrite(gCp.dstRef, &wcount, buf);
            if (werr != noErr || wcount != count) {
                cp_close();
                tx_send_err(OP_CP, gCp.seq, (int32_t)(werr ? werr : ioErr), "cp write failed");
                return true;
            }
        } else if (rerr != eofErr && rerr != noErr) {
            cp_close();
            tx_send_err(OP_CP, gCp.seq, (int32_t)rerr, "cp read failed");
            return true;
        }

        if (rerr == eofErr) {
            (void)FSClose(gCp.srcRef); gCp.srcRef = 0;
            (void)FSClose(gCp.dstRef); gCp.dstRef = 0;

            if (!gCp.inRsrc && gCp.rsrcLen > 0) {
                OSErr e1 = FSpOpenRF(&gCp.srcSpec, fsRdPerm, &gCp.srcRef);
                OSErr e2 = FSpOpenRF(&gCp.dstSpec, fsWrPerm, &gCp.dstRef);
                if (e1 != noErr || e2 != noErr) {
                    cp_close();
                    tx_send_err(OP_CP, gCp.seq, (int32_t)(e1 ? e1 : e2), "cp open rsrc failed");
                    return true;
                }
                (void)SetEOF(gCp.dstRef, (long)gCp.rsrcLen);
                (void)SetFPos(gCp.dstRef, fsFromStart, 0);
                gCp.inRsrc = true;
                return true;
            }

            gCp.active = false;
            tx_send_ok(OP_CP, gCp.seq);
        }
        return true;
    }

    return false;
}

void handle_fs(uint8_t op, uint8_t flags, uint16_t seq,
               const uint8_t *payload, uint32_t len)
{
    uint32_t off = 0;
    Str255   path;
    FSSpec   spec;
    OSErr    err;

    switch (op) {
    case OP_STAT: {
        CInfoPBRec pb;
        uint8_t   *out = tx_payload_buf();
        Boolean    isDir;

        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad stat path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "FSMakeFSSpec failed");
            return;
        }
        err = get_catinfo(&spec, &pb);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "PBGetCatInfo failed");
            return;
        }
        isDir = (pb.hFileInfo.ioFlAttrib & ioDirMask) != 0;
        out[0] = isDir ? 1 : 0;
        out[1] = (pb.hFileInfo.ioFlAttrib & 0x01) ? 1 : 0;
        out[2] = 0;
        out[3] = 0;
        if (isDir) {
            wr_u32(out + 4,  0);
            wr_u32(out + 8,  0);
            wr_u32(out + 12, pb.dirInfo.ioDrCrDat);
            wr_u32(out + 16, pb.dirInfo.ioDrMdDat);
            wr_u32(out + 20, (uint32_t)'fold');
            wr_u32(out + 24, (uint32_t)'MACS');
        } else {
            wr_u32(out + 4,  (uint32_t)pb.hFileInfo.ioFlLgLen);
            wr_u32(out + 8,  (uint32_t)pb.hFileInfo.ioFlRLgLen);
            wr_u32(out + 12, pb.hFileInfo.ioFlCrDat);
            wr_u32(out + 16, pb.hFileInfo.ioFlMdDat);
            wr_u32(out + 20, (uint32_t)pb.hFileInfo.ioFlFndrInfo.fdType);
            wr_u32(out + 24, (uint32_t)pb.hFileInfo.ioFlFndrInfo.fdCreator);
        }
        tx_commit(OP_STAT, FLAG_RESP, seq, 28);
        break;
    }

    case OP_LS: {
        if (gLs.active) {
            tx_send_err(op, seq, ERR_BUSY, "ls busy");
            return;
        }
        if (!read_pstr(payload, len, &off, path)) {
            path[0] = 0;
        }
        if (path[0] == 0) {
            gLs.active  = true;
            gLs.volumes = true;
            gLs.index   = 1;
            gLs.seq     = seq;
        } else {
            CInfoPBRec pb;
            err = FSMakeFSSpec(0, 0, path, &spec);
            if (err != noErr) {
                tx_send_err(op, seq, (int32_t)err, "dir not found");
                return;
            }
            err = get_catinfo(&spec, &pb);
            if (err != noErr) {
                tx_send_err(op, seq, (int32_t)err, "PBGetCatInfo failed");
                return;
            }
            if ((pb.hFileInfo.ioFlAttrib & ioDirMask) == 0) {
                tx_send_err(op, seq, dirNFErr, "not a directory");
                return;
            }
            gLs.active  = true;
            gLs.volumes = false;
            gLs.vRefNum = spec.vRefNum;
            gLs.dirID   = pb.dirInfo.ioDrDirID;
            gLs.index   = 1;
            gLs.seq     = seq;
        }
        break;
    }

    case OP_GET: {
        short refNum;
        if (gGet.active || gGet.sendCsum) {
            tx_send_err(op, seq, ERR_BUSY, "get busy");
            return;
        }
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad get path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "file not found");
            return;
        }
        if (flags & FLAG_RSRC) {
            err = FSpOpenRF(&spec, fsRdPerm, &refNum);
        } else {
            err = FSpOpenDF(&spec, fsRdPerm, &refNum);
        }
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "open failed");
            return;
        }
        gGet.active   = true;
        gGet.sendCsum = false;
        gGet.refNum   = refNum;
        gGet.seq      = seq;
        gGet.flags    = flags;
        gGet.adler    = 1u;
        break;
    }

    case OP_PUT_BEGIN: {
        uint32_t expected;
        OSType   ftype, fcreat;
        short    refNum;
        if (gPut.active) {
            tx_send_err(op, seq, ERR_BUSY, "put busy");
            return;
        }
        if (len < 13) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short put_begin");
            return;
        }
        expected = rd_u32(payload + 0);
        ftype    = (OSType)rd_u32(payload + 4);
        fcreat   = (OSType)rd_u32(payload + 8);
        off      = 12;
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad put path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err == fnfErr) {
            err = FSpCreate(&spec, fcreat ? fcreat : '????',
                            ftype ? ftype : '????', smSystemScript);
            if (err != noErr) {
                tx_send_err(op, seq, (int32_t)err, "FSpCreate failed");
                return;
            }
        } else if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "FSMakeFSSpec failed");
            return;
        }

        if (flags & FLAG_RSRC) {
            err = FSpOpenRF(&spec, fsWrPerm, &refNum);
        } else {
            err = FSpOpenDF(&spec, fsWrPerm, &refNum);
        }
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "open write failed");
            return;
        }
        /* Append mode (FLAG_APPEND) seeks to end without truncating;
         * otherwise pre-allocate disk blocks in a single SetEOF call. */
        if (flags & FLAG_APPEND) {
            (void)SetFPos(refNum, fsFromLEOF, 0);
            expected = 0; /* final size is existing + appended */
        } else if (expected > 0) {
            (void)SetEOF(refNum, (long)expected);
            (void)SetFPos(refNum, fsFromStart, 0);
        } else {
            (void)SetEOF(refNum, 0);
        }

        gPut.active   = true;
        gPut.useCsum  = (flags & FLAG_CHECKSUM) != 0;
        gPut.refNum   = refNum;
        gPut.seq      = seq;
        gPut.expected = expected;
        gPut.written  = 0;
        gPut.adler    = 1u;
        gPut.lastTick = (uint32_t)TickCount();
        tx_send_ok(OP_PUT_BEGIN, seq);
        break;
    }

    case OP_PUT_DATA: {
        if (!gPut.active) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "no active put");
            return;
        }
        gPut.lastTick = (uint32_t)TickCount();
        if (len > 0) {
            long count = (long)len;
            err = FSWrite(gPut.refNum, &count, payload);
            if (err != noErr) {
                (void)FSClose(gPut.refNum);
                gPut.active = false;
                tx_send_err(op, seq, (int32_t)err, "FSWrite failed");
                return;
            }
            gPut.written += (uint32_t)count;
            if (gPut.useCsum) {
                gPut.adler = adler32_update(gPut.adler, payload, (uint32_t)count);
            }
        }
        if (flags & FLAG_EOF) {
            uint8_t *out     = tx_payload_buf();
            uint32_t written = gPut.written;
            uint32_t exp     = gPut.expected;
            uint32_t adler   = gPut.adler;
            Boolean  useCsum = gPut.useCsum;
        /* Trim pre-allocated EOF if actual written differs (skip in append mode) */
        if (exp > 0 && exp != written) {
            (void)SetEOF(gPut.refNum, (long)written);
        }
            (void)FSClose(gPut.refNum);
            gPut.active = false;
            if (exp > 0 && written != exp) {
                tx_send_err(OP_PUT_DATA, seq, ERR_LEN_MISMATCH, "size mismatch");
                return;
            }
            wr_u32(out + 0, written);
            if (useCsum) {
                wr_u32(out + 4, adler);
                tx_commit(OP_PUT_DATA, FLAG_RESP | FLAG_EOF | FLAG_CHECKSUM, seq, 8);
            } else {
                tx_commit(OP_PUT_DATA, FLAG_RESP | FLAG_EOF, seq, 4);
            }
        }
        break;
    }

    case OP_PUT_ABORT: {
        if (gPut.active) {
            (void)SetEOF(gPut.refNum, (long)gPut.written);
            (void)FSClose(gPut.refNum);
            gPut.active = false;
        }
        tx_send_ok(OP_PUT_ABORT, seq);
        break;
    }

    case OP_MKDIR: {
        long createdID = 0;
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad mkdir path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr && err != fnfErr) {
            tx_send_err(op, seq, (int32_t)err, "FSMakeFSSpec failed");
            return;
        }
        err = FSpDirCreate(&spec, smSystemScript, &createdID);
        if (err == noErr) {
            tx_send_ok(OP_MKDIR, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "FSpDirCreate failed");
        }
        break;
    }

    case OP_RM: {
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad rm path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "file not found");
            return;
        }
        err = FSpDelete(&spec);
        if (err == noErr) {
            tx_send_ok(OP_RM, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "FSpDelete failed");
        }
        break;
    }

    case OP_MV: {
        Str255 dst;
        FSSpec dstSpec;
        if (!read_pstr(payload, len, &off, path) || path[0] == 0 ||
            !read_pstr(payload, len, &off, dst)  || dst[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad mv paths");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "src not found");
            return;
        }
        err = FSMakeFSSpec(0, 0, dst, &dstSpec);
        if (err != noErr && err != fnfErr) {
            tx_send_err(op, seq, (int32_t)err, "bad dst");
            return;
        }
        if (spec.vRefNum == dstSpec.vRefNum && spec.parID == dstSpec.parID) {
            err = FSpRename(&spec, dstSpec.name);
        } else {
            CMovePBRec cm;
            memset(&cm, 0, sizeof(cm));
            cm.ioVRefNum  = spec.vRefNum;
            cm.ioDirID    = spec.parID;
            cm.ioNamePtr  = spec.name;
            cm.ioNewDirID = dstSpec.parID;
            err = PBCatMoveSync(&cm);
            if (err == noErr &&
                (spec.name[0] != dstSpec.name[0] ||
                 memcmp(&spec.name[1], &dstSpec.name[1], spec.name[0]) != 0)) {
                FSSpec moved = dstSpec;
                memcpy(moved.name, spec.name, spec.name[0] + 1);
                err = FSpRename(&moved, dstSpec.name);
            }
        }
        if (err == noErr) {
            tx_send_ok(OP_MV, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "mv failed");
        }
        break;
    }

    case OP_CP: {
        Str255     dst;
        FSSpec     dstSpec;
        CInfoPBRec pb;
        OSErr      e1, e2;

        if (gCp.active) {
            tx_send_err(op, seq, ERR_BUSY, "cp busy");
            return;
        }
        if (!read_pstr(payload, len, &off, path) || path[0] == 0 ||
            !read_pstr(payload, len, &off, dst)  || dst[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad cp paths");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "src not found");
            return;
        }
        err = get_catinfo(&spec, &pb);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "PBGetCatInfo failed");
            return;
        }
        if ((pb.hFileInfo.ioFlAttrib & ioDirMask) != 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "source is a directory");
            return;
        }
        err = FSMakeFSSpec(0, 0, dst, &dstSpec);
        if (err != noErr && err != fnfErr) {
            tx_send_err(op, seq, (int32_t)err, "bad dst");
            return;
        }
        if (spec.vRefNum == dstSpec.vRefNum && spec.parID == dstSpec.parID &&
            same_pstr_ci(spec.name, dstSpec.name)) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "src and dst are the same file");
            return;
        }
        if (err == fnfErr) {
            err = FSpCreate(&dstSpec,
                            pb.hFileInfo.ioFlFndrInfo.fdCreator,
                            pb.hFileInfo.ioFlFndrInfo.fdType,
                            smSystemScript);
            if (err != noErr) {
                tx_send_err(op, seq, (int32_t)err, "create dst failed");
                return;
            }
        } else {
            FInfo fi;
            if (FSpGetFInfo(&dstSpec, &fi) == noErr) {
                fi.fdType    = pb.hFileInfo.ioFlFndrInfo.fdType;
                fi.fdCreator = pb.hFileInfo.ioFlFndrInfo.fdCreator;
                (void)FSpSetFInfo(&dstSpec, &fi);
            }
        }

        memset(&gCp, 0, sizeof(gCp));
        gCp.srcSpec = spec;
        gCp.dstSpec = dstSpec;
        gCp.rsrcLen = (uint32_t)pb.hFileInfo.ioFlRLgLen;
        gCp.seq     = seq;
        e1 = FSpOpenDF(&spec, fsRdPerm, &gCp.srcRef);
        e2 = FSpOpenDF(&dstSpec, fsWrPerm, &gCp.dstRef);
        if (e1 != noErr || e2 != noErr) {
            cp_close();
            tx_send_err(op, seq, (int32_t)(e1 ? e1 : e2), "cp open data failed");
            return;
        }
        if (pb.hFileInfo.ioFlLgLen > 0) {
            (void)SetEOF(gCp.dstRef, pb.hFileInfo.ioFlLgLen);
            (void)SetFPos(gCp.dstRef, fsFromStart, 0);
        } else {
            (void)SetEOF(gCp.dstRef, 0);
        }
        gCp.active = true;
        break;
    }

    case OP_LOCK: {
        uint8_t lock;
        if (len < 2) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short lock frame");
            return;
        }
        lock = payload[0];
        off  = 1;
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad lock path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "file not found");
            return;
        }
        err = lock ? FSpSetFLock(&spec) : FSpRstFLock(&spec);
        if (err == noErr) {
            tx_send_ok(OP_LOCK, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "lock/unlock failed");
        }
        break;
    }

    case OP_TOUCH: {
        unsigned long nowSecs = 0;
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad touch path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err == fnfErr) {
            err = FSpCreate(&spec, 'ttxt', 'TEXT', smSystemScript);
            if (err == noErr) {
                tx_send_ok(OP_TOUCH, seq);
            } else {
                tx_send_err(op, seq, (int32_t)err, "touch create failed");
            }
            return;
        }
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "FSMakeFSSpec failed");
            return;
        }
        GetDateTime(&nowSecs);
        {
            CInfoPBRec pb;
            err = get_catinfo(&spec, &pb);
            if (err == noErr) {
                pb.hFileInfo.ioNamePtr   = (StringPtr)spec.name;
                pb.hFileInfo.ioVRefNum   = spec.vRefNum;
                pb.hFileInfo.ioDirID     = spec.parID;
                pb.hFileInfo.ioFDirIndex = 0;
                pb.hFileInfo.ioFlMdDat   = nowSecs;
                err = PBSetCatInfoSync(&pb);
            }
        }
        if (err == noErr) {
            tx_send_ok(OP_TOUCH, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "touch mtime failed");
        }
        break;
    }

    case OP_CHTYPE: {
        OSType ftype, fcreat;
        FInfo  fi;
        if (len < 10) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "short chtype frame");
            return;
        }
        ftype  = (OSType)rd_u32(payload + 0);
        fcreat = (OSType)rd_u32(payload + 4);
        off    = 8;
        if (!read_pstr(payload, len, &off, path) || path[0] == 0) {
            tx_send_err(op, seq, ERR_BAD_FRAME, "bad chtype path");
            return;
        }
        err = FSMakeFSSpec(0, 0, path, &spec);
        if (err != noErr) {
            tx_send_err(op, seq, (int32_t)err, "file not found");
            return;
        }
        err = FSpGetFInfo(&spec, &fi);
        if (err == noErr) {
            fi.fdType    = ftype;
            fi.fdCreator = fcreat;
            err = FSpSetFInfo(&spec, &fi);
        }
        if (err == noErr) {
            tx_send_ok(OP_CHTYPE, seq);
        } else {
            tx_send_err(op, seq, (int32_t)err, "settype failed");
        }
        break;
    }

    case OP_DF: {
        uint8_t   *dst = tx_payload_buf();
        uint32_t   pos = 2;
        uint16_t   count = 0;
        short      idx = 1;
        Str63      vname;

        for (;;) {
            XVolumeParam xpb;
            uint64_t     totalBytes = 0, freeBytes = 0;

            memset(&xpb, 0, sizeof(xpb));
            vname[0] = 0;
            xpb.ioNamePtr  = vname;
            xpb.ioVolIndex = idx++;
            err = PBXGetVolInfoSync(&xpb);
            if (err == nsvErr) {
                break;
            }
            if (err != noErr) {
                HParamBlockRec hpb;
                memset(&hpb, 0, sizeof(hpb));
                vname[0] = 0;
                hpb.volumeParam.ioNamePtr  = vname;
                hpb.volumeParam.ioVolIndex = (short)(idx - 1);
                err = PBHGetVInfoSync(&hpb);
                if (err == nsvErr) {
                    break;
                }
                if (err != noErr) {
                    tx_send_err(op, seq, (int32_t)err, "df failed");
                    return;
                }
                totalBytes = (uint64_t)(uint32_t)hpb.volumeParam.ioVNmAlBlks *
                             (uint64_t)(uint32_t)hpb.volumeParam.ioVAlBlkSiz;
                freeBytes  = (uint64_t)(uint32_t)hpb.volumeParam.ioVFrBlk *
                             (uint64_t)(uint32_t)hpb.volumeParam.ioVAlBlkSiz;
            } else {
                memcpy(&totalBytes, &xpb.ioVTotalBytes, 8);
                memcpy(&freeBytes,  &xpb.ioVFreeBytes,  8);
            }
            if (pos + 17 + vname[0] > OS9D_MAX_PAYLOAD) {
                break;
            }
            wr_u32(dst + pos + 0,  (uint32_t)(totalBytes >> 32));
            wr_u32(dst + pos + 4,  (uint32_t)(totalBytes & 0xFFFFFFFFu));
            wr_u32(dst + pos + 8,  (uint32_t)(freeBytes >> 32));
            wr_u32(dst + pos + 12, (uint32_t)(freeBytes & 0xFFFFFFFFu));
            dst[pos + 16] = vname[0];
            if (vname[0] > 0) {
                memcpy(dst + pos + 17, &vname[1], vname[0]);
            }
            pos += (uint32_t)(17 + vname[0]);
            count++;
        }
        wr_u16(dst, count);
        tx_commit(OP_DF, FLAG_RESP, seq, pos);
        break;
    }

    default:
        tx_send_err(op, seq, ERR_UNKNOWN_OP, "unknown fs op");
        break;
    }
}
