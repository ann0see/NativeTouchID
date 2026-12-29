//
// ntid_goodix_moc.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_goodix_moc.hpp"

#include <algorithm>
#include <chrono>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

namespace {

static constexpr uint16_t kGoodixVendorID = 0x27C6U;
static constexpr uint8_t kGoodixInterface = 0U;
static constexpr uint8_t kGoodixEpOut = 0x01U;
static constexpr uint8_t kGoodixEpIn = 0x83U;

static constexpr size_t kPkgHeaderSize = 8U;
static constexpr size_t kPkgCrcSize = 4U;
static constexpr size_t kEpInMaxBufSize = 2048U;
static constexpr size_t kTemplateIdSize = 32U;
static constexpr size_t kMaxUserPayloadSize = 56U;
static constexpr uint8_t kMaxFingerSlots = 20U;

static constexpr uint32_t kCmdTimeoutMs = 1500U;
static constexpr uint32_t kAckTimeoutMs = 2000U;
static constexpr uint32_t kDataTimeoutMs = 5000U;
static constexpr uint32_t kWaitSliceMs = 4000U;

static constexpr uint8_t kGxSuccess = 0x00U;
static constexpr uint8_t kGxFailed = 0x80U;
static constexpr uint8_t kGxErrNoExist = 0x9CU;
static constexpr uint8_t kGxErrWaitFingerUpTimeout = 0xC7U;

static constexpr uint8_t kCmdRespAck = 0xAAU;
static constexpr uint8_t kCmdEnrollUpdate = 0xA0U;
static constexpr uint8_t kCmdEnrollInit = 0xA1U;
static constexpr uint8_t kCmdCaptureData = 0xA2U;
static constexpr uint8_t kCmdCheckDuplicate = 0xA3U;
static constexpr uint8_t kCmdCommitEnroll = 0xA4U;
static constexpr uint8_t kCmdIdentify = 0xA5U;
static constexpr uint8_t kCmdGetFingerList = 0xA6U;
static constexpr uint8_t kCmdDeleteTemplate = 0xA7U;
static constexpr uint8_t kCmdFingerMode = 0xB0U;
static constexpr uint8_t kCmdUpdateConfig = 0xC0U;
static constexpr uint8_t kCmdGetVersion = 0xD0U;
static constexpr uint8_t kCmdPowerBtnShield = 0xE0U;
static constexpr uint8_t kCmdLed = 0xE9U;  // Windows Hello indicator command (16-byte payload)
static constexpr uint8_t kCmdB3 = 0xB3U;  // Windows Hello post-finger-up indicator reset
static constexpr uint8_t kLedWhite[16] = {0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0};
static constexpr uint8_t kLedRed[16]   = {0x00, 0x02, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0, 0x03, 0, 0, 0};
static constexpr uint8_t kLedGreen[16] = {0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0};

static constexpr uint8_t kSubDefault = 0x00U;
static constexpr uint8_t kSubDeleteAll = 0x01U;
static constexpr uint8_t kSubWriteConfigFlash = 0x01U;
static constexpr uint8_t kSubWaitFingerUp = 0x02U;
static constexpr uint8_t kSubShieldOff = 0x00U;
static constexpr uint8_t kSubShieldOn = 0x01U;

static constexpr uint8_t kBaseSensorConfig[26] {
    0x00U, 0x00U, 0x64U, 0x50U, 0x0FU, 0x41U, 0x08U, 0x0AU, 0x18U, 0x00U, 0x00U, 0x23U, 0x00U,
    0x00U, 0x01U, 0x01U, 0x00U, 0x01U, 0x01U, 0x01U, 0x01U, 0x00U, 0x01U, 0x01U, 0x05U, 0x05U,
};

static constexpr uint16_t kGoodixMocProductIDs[] {
    0x5840U, 0x6014U, 0x6082U, 0x6090U, 0x6092U, 0x6094U, 0x609AU, 0x609CU, 0x60A2U, 0x60A4U, 0x60BCU,
    0x60C2U, 0x6304U, 0x631CU, 0x633CU, 0x634CU, 0x6382U, 0x6384U, 0x639CU, 0x63ACU, 0x63BCU, 0x63CCU,
    0x6496U, 0x650AU, 0x650CU, 0x6582U, 0x6584U, 0x658CU, 0x6592U, 0x6594U, 0x659AU, 0x659CU, 0x6A94U,
    0x6512U, 0x6890U, 0x689AU, 0x66A9U, 0x6984U, 0x65BAU, 0x6515U, 0x66ACU, 0x660AU,
};

static bool isSupportedGoodixMocPID(uint16_t pid) {
    for (uint16_t p : kGoodixMocProductIDs) {
        if (p == pid)
            return true;
    }
    return false;
}

static uint16_t readU16LE(const uint8_t *p) { return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8); }

static uint32_t readU32LE(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static std::string extractCString(const uint8_t *buf, size_t maxLen) {
    size_t n = 0;
    while (n < maxLen && buf[n] != '\0')
        n++;
    return std::string(reinterpret_cast<const char *>(buf), n);
}

}

NTIDGoodixMocSensor::~NTIDGoodixMocSensor() { close(); }

uint8_t NTIDGoodixMocSensor::calcCRC8(const uint8_t *data, size_t len) {
    unsigned int crc = 0;
    for (size_t j = 0; j < len; j++) {
        crc ^= static_cast<unsigned int>(data[j]) << 8;
        for (int i = 0; i < 8; i++) {
            if ((crc & 0x8000U) != 0U)
                crc ^= (0x1070U << 3);
            crc <<= 1;
        }
    }
    return static_cast<uint8_t>(~(crc >> 8));
}

uint32_t NTIDGoodixMocSensor::calcCRC32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
    }
    return crc ^ 0xFFFFFFFFU;
}

bool NTIDGoodixMocSensor::buildPacket(uint8_t cmd0,
                                      uint8_t cmd1,
                                      uint8_t seq,
                                      const uint8_t *payload,
                                      size_t payloadLen,
                                      std::vector<uint8_t> &packetOut) {
    if (payloadLen > 0xFFFFU - kPkgCrcSize || (payloadLen > 0 && !payload))
        return false;

    const size_t totalLen = kPkgHeaderSize + payloadLen + kPkgCrcSize;
    packetOut.assign(totalLen, 0);
    packetOut[0] = cmd0;
    packetOut[1] = cmd1;
    packetOut[2] = 0;
    packetOut[3] = seq;
    const uint16_t wireLen = static_cast<uint16_t>(payloadLen + kPkgCrcSize);
    packetOut[4] = static_cast<uint8_t>(wireLen & 0xFFU);
    packetOut[5] = static_cast<uint8_t>((wireLen >> 8) & 0xFFU);
    packetOut[6] = calcCRC8(packetOut.data(), 6U);
    packetOut[7] = static_cast<uint8_t>(~packetOut[6]);

    if (payloadLen > 0)
        memcpy(packetOut.data() + kPkgHeaderSize, payload, payloadLen);

    const uint32_t crc = calcCRC32(packetOut.data(), kPkgHeaderSize + payloadLen);
    const size_t crcOff = kPkgHeaderSize + payloadLen;
    packetOut[crcOff + 0] = static_cast<uint8_t>(crc & 0xFFU);
    packetOut[crcOff + 1] = static_cast<uint8_t>((crc >> 8) & 0xFFU);
    packetOut[crcOff + 2] = static_cast<uint8_t>((crc >> 16) & 0xFFU);
    packetOut[crcOff + 3] = static_cast<uint8_t>((crc >> 24) & 0xFFU);
    return true;
}

bool NTIDGoodixMocSensor::parsePacket(
    const uint8_t *buf, size_t len, uint8_t &cmd0Out, uint8_t &cmd1Out, std::vector<uint8_t> &bodyOut) {
    bodyOut.clear();
    if (!buf || len < kPkgHeaderSize + kPkgCrcSize)
        return false;

    const uint8_t expectedCrc8 = calcCRC8(buf, 6U);
    if (buf[6] != expectedCrc8 || buf[7] != static_cast<uint8_t>(~expectedCrc8))
        return false;

    const uint16_t wireLen = readU16LE(buf + 4);
    if (wireLen < kPkgCrcSize)
        return false;

    const size_t bodyLen = static_cast<size_t>(wireLen) - kPkgCrcSize;
    const size_t crcOff = kPkgHeaderSize + bodyLen;
    if (crcOff + kPkgCrcSize > len)
        return false;

    const uint32_t expectedCrc32 = calcCRC32(buf, crcOff);
    const uint32_t gotCrc32 = readU32LE(buf + crcOff);
    if (expectedCrc32 != gotCrc32)
        return false;

    cmd0Out = buf[0];
    cmd1Out = buf[1];
    bodyOut.assign(buf + kPkgHeaderSize, buf + crcOff);
    return true;
}

std::string NTIDGoodixMocSensor::formatUserTag(uint32_t uid, const uint8_t uuid[16]) {
    char tag[64];
    snprintf(tag,
             sizeof(tag),
             "ntid:%u:%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
             uid,
             uuid[0],
             uuid[1],
             uuid[2],
             uuid[3],
             uuid[4],
             uuid[5],
             uuid[6],
             uuid[7],
             uuid[8],
             uuid[9],
             uuid[10],
             uuid[11],
             uuid[12],
             uuid[13],
             uuid[14],
             uuid[15]);
    return tag;
}

bool NTIDGoodixMocSensor::parseUserTag(const uint8_t *buf, size_t len, uint32_t &uidOut, uint8_t uuidOut[16]) {
    if (!buf || len == 0 || len > kMaxUserPayloadSize)
        return false;

    std::string tag(reinterpret_cast<const char *>(buf), len);
    while (!tag.empty() && tag.back() == '\0')
        tag.pop_back();
    if (tag.rfind("ntid:", 0) != 0)
        return false;
    size_t sep = tag.find(':', 5);
    if (sep == std::string::npos || tag.size() - (sep + 1) != 32U)
        return false;

    unsigned long parsedUid = 0;
    try {
        parsedUid = std::stoul(tag.substr(5, sep - 5));
    } catch (...) {
        return false;
    }

    const char *hex = tag.c_str() + sep + 1;
    uint8_t uuid[16] {};
    for (int i = 0; i < 16; i++) {
        unsigned int byteVal = 0;
        if (sscanf(hex + i * 2, "%2x", &byteVal) != 1)
            return false;
        uuid[i] = static_cast<uint8_t>(byteVal);
    }

    uidOut = static_cast<uint32_t>(parsedUid);
    memcpy(uuidOut, uuid, 16);
    return true;
}

std::vector<uint8_t> NTIDGoodixMocSensor::encodeFingerID(const uint8_t tid[32], const std::string &userTag) {
    const size_t uidLen = std::min(userTag.size(), kMaxUserPayloadSize);
    const uint16_t fidBodyLen = static_cast<uint16_t>(70U + uidLen);
    std::vector<uint8_t> out(static_cast<size_t>(fidBodyLen) + 2U, 0);

    size_t off = 0;
    out[off++] = static_cast<uint8_t>(fidBodyLen & 0xFFU);
    out[off++] = static_cast<uint8_t>((fidBodyLen >> 8) & 0xFFU);
    out[off++] = 0x43U;
    out[off++] = 0x01U;
    out[off++] = 0x01U;
    out[off++] = 0x00U;
    off += 32U;
    memcpy(out.data() + off, tid, kTemplateIdSize);
    off += kTemplateIdSize;
    out[off++] = static_cast<uint8_t>(uidLen);
    if (uidLen > 0) {
        memcpy(out.data() + off, userTag.data(), uidLen);
        off += uidLen;
    }
    out[off++] = 0x00U;
    return out;
}

bool NTIDGoodixMocSensor::parseTemplateEntry(const uint8_t *buf, size_t len, TemplateEntry &out) {
    out = {};
    if (!buf || len < 69U || buf[0] != 0x43U)
        return false;
    out.type = buf[1];
    out.fingerIndex = buf[2];
    memcpy(out.accountID, buf + 4, 32U);
    memcpy(out.tid, buf + 36, kTemplateIdSize);
    const uint8_t payloadSize = buf[68];
    if (payloadSize > kMaxUserPayloadSize || 69U + static_cast<size_t>(payloadSize) > len)
        return false;
    out.payload.assign(buf + 69, buf + 69 + payloadSize);
    return true;
}

uint32_t NTIDGoodixMocSensor::enrollStagesForProduct(uint16_t productID) {
    switch (productID) {
    case 0x6014U:
    case 0x6090U:
    case 0x6092U:
    case 0x6094U:
    case 0x609AU:
    case 0x609CU:
    case 0x60A2U:
    case 0x60A4U:
    case 0x60BCU:
    case 0x60C2U:
    case 0x6304U:
    case 0x631CU:
    case 0x633CU:
    case 0x634CU:
    case 0x6382U:
    case 0x6384U:
    case 0x639CU:
    case 0x63ACU:
    case 0x63BCU:
    case 0x63CCU:
    case 0x6496U:
    case 0x650AU:
    case 0x650CU:
    case 0x6582U:
    case 0x659AU:
    case 0x65BAU:
    case 0x6890U:
    case 0x6984U:
    case 0x6A94U:
        return 12U;
    case 0x6515U:
        return 17U;
    default:
        return 8U;
    }
}

void NTIDGoodixMocSensor::initSensorConfig(uint8_t cfgOut[128], uint32_t enrollStages) {
    memset(cfgOut, 0, 128U);
    memcpy(cfgOut, kBaseSensorConfig, sizeof(kBaseSensorConfig));
    cfgOut[6] = static_cast<uint8_t>(enrollStages);
    cfgOut[26] = 1U;
    const uint32_t crc = calcCRC32(cfgOut, 124U);
    cfgOut[124] = static_cast<uint8_t>(crc & 0xFFU);
    cfgOut[125] = static_cast<uint8_t>((crc >> 8) & 0xFFU);
    cfgOut[126] = static_cast<uint8_t>((crc >> 16) & 0xFFU);
    cfgOut[127] = static_cast<uint8_t>((crc >> 24) & 0xFFU);
}

bool NTIDGoodixMocSensor::findPresentDevice(uint16_t &productOut, NTIDUSBDeviceInfo *infoOut) {
    auto devices = NTIDUSBDevice::enumerateDevices(kGoodixVendorID, 0);
    for (const auto &dev : devices) {
        if (isSupportedGoodixMocPID(dev.productID)) {
            productOut = dev.productID;
            if (infoOut)
                *infoOut = dev;
            return true;
        }
    }
    return false;
}

const NTIDSensorDescriptor &NTIDGoodixMocSensor::staticDescriptor() {
    static const NTIDSensorDescriptor kDesc = []() {
        NTIDSensorDescriptor d {};
        d.id = "goodixmoc";
        d.displayName = "Goodix Match-on-Chip USB Fingerprint Sensor";
        d.vendor = "Goodix";
        d.usbMatches.reserve(sizeof(kGoodixMocProductIDs) / sizeof(kGoodixMocProductIDs[0]));
        for (uint16_t pid : kGoodixMocProductIDs)
            d.usbMatches.push_back({kGoodixVendorID, pid});
        d.capabilities = kNTIDSensorCapMatchOnChip;
        d.enrollSamples = 8U;
        return d;
    }();
    return kDesc;
}

const NTIDSensorDescriptor &NTIDGoodixMocSensor::descriptor() const { return staticDescriptor(); }

bool NTIDGoodixMocSensor::probe(std::string *detailOut) const {
    uint16_t pid = 0;
    NTIDUSBDeviceInfo info {};
    if (!findPresentDevice(pid, &info))
        return false;
    if (detailOut) {
        char buf[128];
        snprintf(buf,
                 sizeof(buf),
                 "usb=%04x:%04x loc=0x%x%s%s",
                 info.vendorID,
                 info.productID,
                 info.locationID,
                 info.productName.empty() ? "" : " ",
                 info.productName.c_str());
        *detailOut = buf;
    }
    return true;
}

void NTIDGoodixMocSensor::logMsg(const char *fmt, ...) const {
    if (!initOpts_.verbose && !callbacks_.onLog)
        return;
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (callbacks_.onLog)
        callbacks_.onLog(std::string("[goodixmoc] ") + buf);
    else if (initOpts_.verbose)
        fprintf(stderr, "[goodixmoc] %s\n", buf);
}

bool NTIDGoodixMocSensor::readPacket(uint32_t timeoutMs,
                                     uint8_t &cmd0Out,
                                     uint8_t &cmd1Out,
                                     std::vector<uint8_t> &bodyOut,
                                     bool *timedOut,
                                     std::string *errorOut) {
    if (timedOut)
        *timedOut = false;
    uint8_t buf[kEpInMaxBufSize];
    for (int zlp = 0; zlp < 4; zlp++) {
        size_t got = 0;
        bool to = false;
        if (!usb_.bulkRead(buf, sizeof(buf), got, timeoutMs, &to, errorOut)) {
            if (timedOut)
                *timedOut = to;
            return false;
        }
        if (got == 0)
            continue;
        if (!parsePacket(buf, got, cmd0Out, cmd1Out, bodyOut)) {
            if (errorOut)
                *errorOut = "invalid Goodix MOC packet header or CRC32";
            return false;
        }
        return true;
    }
    if (errorOut)
        *errorOut = "repeated zero-length USB packets from Goodix MOC";
    return false;
}

bool NTIDGoodixMocSensor::sendCommand(uint8_t cmd0,
                                      uint8_t cmd1,
                                      const uint8_t *payload,
                                      size_t payloadLen,
                                      std::vector<uint8_t> &respBodyOut,
                                      bool waitCancelable,
                                      uint64_t opId,
                                      std::string *errorOut) {
    respBodyOut.clear();
    // A previous aborted command can leave a stale ACK/data packet in the IN
    // pipe (e.g. the 0xE0 shield ACK arriving when we expect the 0xA2 capture ACK).
    // Flush before each command and retry the ACK once.
    usb_.drainInEndpoint(10U, 16U);
    bool acked = false;
    uint8_t ackCmd0 = 0;
    uint8_t ackCmd1 = 0;
    std::vector<uint8_t> ackBody;
    for (int attempt = 0; attempt < 2 && !acked; attempt++) {
        std::vector<uint8_t> pkg;
        if (!buildPacket(cmd0, cmd1, seq_++, payload, payloadLen, pkg)) {
            if (errorOut)
                *errorOut = "failed to build Goodix MOC packet";
            return false;
        }
        if (!usb_.bulkWrite(pkg.data(), pkg.size(), kCmdTimeoutMs, errorOut))
            return false;
        if (readPacket(kAckTimeoutMs, ackCmd0, ackCmd1, ackBody, nullptr, errorOut) &&
            ackCmd0 == kCmdRespAck && ackBody.size() >= 2U && ackBody[1] == cmd0) {
            acked = true;
        } else {
            usb_.drainInEndpoint(20U, 16U);
        }
    }
    if (!acked) {
        if (errorOut) {
            char msg[96];
            snprintf(msg,
                     sizeof(msg),
                     "unexpected Goodix MOC ACK (cmd0=0x%02x ack=0x%02x want=0x%02x)",
                     ackCmd0,
                     ackBody.size() >= 2U ? ackBody[1] : 0U,
                     cmd0);
            *errorOut = msg;
        }
        return false;
    }

    for (;;) {
        uint8_t dataCmd0 = 0;
        uint8_t dataCmd1 = 0;
        bool timedOut = false;
        const uint32_t timeout = waitCancelable ? kWaitSliceMs : kDataTimeoutMs;
        if (readPacket(timeout, dataCmd0, dataCmd1, respBodyOut, &timedOut, errorOut)) {
            if (dataCmd0 != cmd0) {
                if (errorOut) {
                    char msg[96];
                    snprintf(msg, sizeof(msg), "unexpected Goodix MOC reply cmd0=0x%02x want=0x%02x", dataCmd0, cmd0);
                    *errorOut = msg;
                }
                return false;
            }
            return true;
        }
        if (waitCancelable &&
            timedOut &&
            !stopWorker_.load() &&
            !sleepRequested_.load() &&
            (opId == 0 || activeOpId_.load() == opId))
            continue;
        return false;
    }
}

bool NTIDGoodixMocSensor::setPowerButtonShield(bool enable) {
    if (!usb_.isOpen())
        return false;
    usb_.drainInEndpoint(10U, 16U);
    std::vector<uint8_t> resp;
    std::string cmdErr;
    const bool sent = sendCommand(
        kCmdPowerBtnShield, enable ? kSubShieldOn : kSubShieldOff, nullptr, 0, resp, false, 0, &cmdErr);
    logMsg("shield %s sent=%d resp=0x%02x len=%zu bytes=%02x %02x %02x %02x err=%s",
           enable ? "on" : "off",
           sent ? 1 : 0,
           resp.empty() ? 0xFFU : resp[0],
           resp.size(),
           resp.size() > 0 ? resp[0] : 0,
           resp.size() > 1 ? resp[1] : 0,
           resp.size() > 2 ? resp[2] : 0,
           resp.size() > 3 ? resp[3] : 0,
           cmdErr.c_str());
    if (!sent)
        return false;
    if (resp.empty() || resp[0] >= kGxFailed)
        return false;
    powerShieldOn_ = enable;
    return true;
}

void NTIDGoodixMocSensor::setMatchHint(uint32_t uid) {
    lastMatchUid_ = uid;
}

bool NTIDGoodixMocSensor::setLedPayload(const uint8_t payload[16]) {
    if (!usb_.isOpen())
        return false;
    std::vector<uint8_t> resp;
    if (!sendCommand(kCmdLed, kSubDefault, payload, 16U, resp, false, 0, nullptr))
        return false;
    return !resp.empty() && resp[0] < kGxFailed;
}

bool NTIDGoodixMocSensor::waitForFingerUp(uint64_t opId) {
    const uint8_t dummy = 0;
    while (!stopWorker_.load() && !sleepRequested_.load() && (opId == 0 || activeOpId_.load() == opId)) {
        std::vector<uint8_t> resp;
        if (!sendCommand(kCmdFingerMode, kSubWaitFingerUp, &dummy, 1U, resp, true, opId, nullptr))
            return false;
        if (resp.empty())
            return false;
        if (resp[0] == kGxErrWaitFingerUpTimeout)
            continue;
        return resp[0] == kGxSuccess;
    }
    return false;
}

bool NTIDGoodixMocSensor::queryFingerList(std::vector<TemplateEntry> &listOut, std::string *errorOut) {
    listOut.clear();
    const uint8_t dummy = 0;
    std::vector<uint8_t> body;
    if (!sendCommand(kCmdGetFingerList, kSubDefault, &dummy, 1U, body, false, 0, errorOut))
        return false;
    if (body.empty() || body[0] != kGxSuccess) {
        if (errorOut)
            *errorOut = "Goodix MOC finger list query failed";
        return false;
    }
    if (body.size() < 2U) {
        if (errorOut)
            *errorOut = "truncated Goodix MOC finger list";
        return false;
    }
    const uint8_t count = body[1];
    if (count > kMaxFingerSlots) {
        if (errorOut)
            *errorOut = "Goodix MOC reported out-of-range template count";
        return false;
    }

    size_t off = 2U;
    for (uint8_t i = 0; i < count; i++) {
        if (off + 2U > body.size()) {
            if (errorOut)
                *errorOut = "truncated Goodix MOC template length";
            return false;
        }
        const uint16_t entryLen = readU16LE(body.data() + off);
        off += 2U;
        if (off + entryLen > body.size()) {
            if (errorOut)
                *errorOut = "truncated Goodix MOC template entry";
            return false;
        }
        TemplateEntry entry {};
        if (!parseTemplateEntry(body.data() + off, entryLen, entry)) {
            if (errorOut)
                *errorOut = "corrupted Goodix MOC template storage (run --sensor goodixmoc --tool reset to clear)";
            return false;
        }
        off += entryLen;
        listOut.push_back(std::move(entry));
    }
    enrolledCount_ = static_cast<uint8_t>(listOut.size());
    return true;
}

bool NTIDGoodixMocSensor::deleteEncodedTemplate(const std::vector<uint8_t> &encodedFid, std::string *errorOut) {
    if (encodedFid.size() < 72U)
        return false;
    std::vector<uint8_t> body;
    if (!sendCommand(kCmdDeleteTemplate, kSubDefault, encodedFid.data(), encodedFid.size(), body, false, 0, errorOut))
        return false;
    return !body.empty() && (body[0] < kGxFailed || body[0] == kGxErrNoExist);
}

bool NTIDGoodixMocSensor::initHardware(std::string *errorOut) {
    uint16_t pid = initOpts_.matchedProductID;
    if (pid == 0) {
        if (!findPresentDevice(pid)) {
            if (errorOut)
                *errorOut = "no supported Goodix MOC USB fingerprint sensor detected";
            return false;
        }
    } else if (!isSupportedGoodixMocPID(pid)) {
        if (errorOut)
            *errorOut = "unsupported Goodix MOC USB product ID";
        return false;
    }

    productID_ = pid;
    maxEnrollStages_ = enrollStagesForProduct(pid);
    maxStoredPrints_ = kMaxFingerSlots;
    powerShieldOn_ = false;
    initSensorConfig(sensorCfg_, maxEnrollStages_);

    if (!usb_.open(kGoodixVendorID, pid, kGoodixInterface, kGoodixEpOut, kGoodixEpIn, errorOut))
        return false;

    usb_.clearStalls();
    usb_.drainInEndpoint(40U, 8U);

    const uint8_t dummy = 0;
    std::vector<uint8_t> verBody;
    if (!sendCommand(kCmdGetVersion, kSubDefault, &dummy, 1U, verBody, false, 0, errorOut)) {
        usb_.close();
        return false;
    }
    if (verBody.size() < 1U + 112U) {
        if (errorOut)
            *errorOut = "short Goodix MOC version response";
        usb_.close();
        return false;
    }
    const std::string fwType = extractCString(verBody.data() + 3, 8U);
    fwVersion_ = extractCString(verBody.data() + 11, 8U);
    if (fwType != "APP") {
        if (errorOut)
            *errorOut = "Goodix MOC sensor is not running APP firmware (" + fwType + ")";
        usb_.close();
        return false;
    }

    std::vector<uint8_t> cfgBody;
    if (!sendCommand(
            kCmdUpdateConfig, kSubWriteConfigFlash, sensorCfg_, sizeof(sensorCfg_), cfgBody, false, 0, errorOut)) {
        usb_.close();
        return false;
    }
    if (cfgBody.size() >= 3U && cfgBody[2] > 0 && cfgBody[2] <= kMaxFingerSlots)
        maxStoredPrints_ = cfgBody[2];

    std::vector<TemplateEntry> list;
    std::string listErr;
    if (!queryFingerList(list, &listErr)) {
        // Do not auto-wipe storage on init so Windows Hello prints are never destroyed silently.
        logMsg("finger list check warning: %s", listErr.c_str());
    }

    char serialBuf[48];
    snprintf(serialBuf, sizeof(serialBuf), "GDXMOC-%04X-%08X", productID_, usb_.locationID());
    serial_ = serialBuf;

    {
        uint8_t dummy = 0;
        std::vector<uint8_t> modeBody;
        std::string modeErr;
        const bool ok = sendCommand(kCmdFingerMode, 0x00U, &dummy, 1U, modeBody, false, 0, &modeErr);
        logMsg("finger-mode(get) ok=%d bytes=%02x %02x %02x err=%s",
               ok ? 1 : 0,
               modeBody.size() > 0 ? modeBody[0] : 0,
               modeBody.size() > 1 ? modeBody[1] : 0,
               modeBody.size() > 2 ? modeBody[2] : 0,
               modeErr.c_str());
    }
    (void)setLedPayload(kLedWhite);
    logMsg("ready pid=0x%04x fw=%s enrolled=%u/%u stages=%u",
           productID_,
           fwVersion_.c_str(),
           enrolledCount_,
           maxStoredPrints_,
           maxEnrollStages_);
    return true;
}

void NTIDGoodixMocSensor::shutdownHardware() {
    // Always attempt to disarm: an aborted enroll/match can leave the shield
    // (green LED) on even when powerShieldOn_ never became true.
    (void)setPowerButtonShield(false);
    usb_.close();
}

bool NTIDGoodixMocSensor::open(const NTIDSensorInitOptions &options,
                               const NTIDSensorCallbacks &callbacks,
                               std::string *errorOut) {
    close();
    initOpts_ = options;
    callbacks_ = callbacks;
    stopWorker_.store(false);
    sleepRequested_.store(false);
    needsReinit_.store(false);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);

    if (!initHardware(errorOut))
        return false;

    opened_.store(true);
    worker_ = std::thread(&NTIDGoodixMocSensor::workerLoop, this);
    return true;
}

void NTIDGoodixMocSensor::close() {
    stopWorker_.store(true);
    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    usb_.abortTransfers();
    opCv_.notify_all();
    if (worker_.joinable())
        worker_.join();
    {
        std::lock_guard<std::mutex> lock(usbMutex_);
        shutdownHardware();
    }
    opened_.store(false);
}

bool NTIDGoodixMocSensor::isOpen() const { return opened_.load(); }

std::string NTIDGoodixMocSensor::serialNumber() const { return serial_; }

std::string NTIDGoodixMocSensor::statusSummary() const {
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "goodixmoc:%s pid=0x%04x fw=%s enrolled=%u",
             opened_.load() ? "ready" : "closed",
             productID_,
             fwVersion_.empty() ? "unknown" : fwVersion_.c_str(),
             enrolledCount_);
    return buf;
}

bool NTIDGoodixMocSensor::startEnroll(uint64_t opId,
                                      uint32_t uid,
                                      const uint8_t identityUUID[16],
                                      std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "Goodix MOC sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        enrollUID_ = uid;
        memcpy(enrollUUID_, identityUUID, sizeof(enrollUUID_));
        activeMode_.store(OpMode::Enroll);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDGoodixMocSensor::continueEnroll(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0 || activeOpId_.load() != opId) {
        if (errorOut)
            *errorOut = "no matching Goodix MOC enroll operation";
        return false;
    }
    return true;
}

bool NTIDGoodixMocSensor::startMatch(
    uint64_t opId, const std::vector<NTIDIdentityBlob> &gallery, bool, bool, std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "Goodix MOC sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        matchGallery_ = gallery;
        activeMode_.store(OpMode::Match);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

bool NTIDGoodixMocSensor::startPresenceDetect(uint64_t opId, std::string *errorOut) {
    if (!opened_.load() || opId == 0) {
        if (errorOut)
            *errorOut = "Goodix MOC sensor is not open";
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        activeMode_.store(OpMode::Presence);
        activeOpId_.store(opId);
    }
    opCv_.notify_all();
    return true;
}

void NTIDGoodixMocSensor::cancelOperation(uint64_t opId) {
    if (opId == 0 || activeOpId_.load() == opId) {
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        usb_.abortTransfers();
        opCv_.notify_all();
    }
}

void NTIDGoodixMocSensor::onIdentityRemoved(uint32_t, const uint8_t[16], const std::vector<uint8_t> &templateBlob) {
    if (!opened_.load() || templateBlob.size() < 72U)
        return;
    std::lock_guard<std::mutex> lock(usbMutex_);
    if (!usb_.isOpen())
        return;
    (void)deleteEncodedTemplate(templateBlob);
    std::vector<TemplateEntry> list;
    (void)queryFingerList(list);
}

void NTIDGoodixMocSensor::onAllIdentitiesCleared() {
    if (!opened_.load())
        return;
    std::lock_guard<std::mutex> lock(usbMutex_);
    if (!usb_.isOpen())
        return;
    std::vector<TemplateEntry> list;
    if (!queryFingerList(list))
        return;
    for (const auto &entry : list) {
        uint32_t uid = 0;
        uint8_t uuid[16] {};
        if (parseUserTag(entry.payload.data(), entry.payload.size(), uid, uuid)) {
            std::string tag(reinterpret_cast<const char *>(entry.payload.data()), entry.payload.size());
            auto encoded = encodeFingerID(entry.tid, tag);
            (void)deleteEncodedTemplate(encoded);
        }
    }
    (void)queryFingerList(list);
}

void NTIDGoodixMocSensor::prepareForSleep() {
    sleepRequested_.store(true);
    usb_.abortTransfers();
    opCv_.notify_all();
}

void NTIDGoodixMocSensor::handleWake() {
    sleepRequested_.store(false);
    needsReinit_.store(true);
    opCv_.notify_all();
}

void NTIDGoodixMocSensor::runEnroll(uint64_t opId) {
    uint32_t uid = 0;
    uint8_t uuid[16] {};
    {
        std::lock_guard<std::mutex> lock(opMutex_);
        uid = enrollUID_;
        memcpy(uuid, enrollUUID_, sizeof(uuid));
    }

    std::lock_guard<std::mutex> lock(usbMutex_);
    (void)setPowerButtonShield(true);
    auto disarmShield = [this]() { (void)setPowerButtonShield(false); };

    std::vector<TemplateEntry> list;
    std::string err;
    if (!queryFingerList(list, &err)) {
        disarmShield();
        if (callbacks_.onEnrollFailed && activeOpId_.load() == opId)
            callbacks_.onEnrollFailed(opId, err);
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        return;
    }
    if (list.size() >= maxStoredPrints_) {
        disarmShield();
        if (callbacks_.onEnrollFailed && activeOpId_.load() == opId)
            callbacks_.onEnrollFailed(opId, "Goodix MOC on-chip template storage full");
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        return;
    }

    const uint8_t dummy = 0;
    std::vector<uint8_t> initBody;
    if (!sendCommand(kCmdEnrollInit, kSubDefault, &dummy, 1U, initBody, false, opId, &err) ||
        initBody.size() < 1U + kTemplateIdSize ||
        initBody[0] != kGxSuccess) {
        disarmShield();
        if (callbacks_.onEnrollFailed && activeOpId_.load() == opId)
            callbacks_.onEnrollFailed(opId, err.empty() ? "Goodix MOC enroll init failed" : err);
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        return;
    }

    uint8_t tid[kTemplateIdSize] {};
    memcpy(tid, initBody.data() + 1, kTemplateIdSize);

    uint32_t stage = 0;
    while (stage < maxEnrollStages_ && !stopWorker_.load() && !sleepRequested_.load() && activeOpId_.load() == opId) {
        const uint8_t capParam[3] {0x00U, sensorCfg_[4], sensorCfg_[5]};
        std::vector<uint8_t> capBody;
        if (!sendCommand(kCmdCaptureData, kSubDefault, capParam, sizeof(capParam), capBody, true, opId, &err)) {
            if (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
                logMsg("enroll capture error: %s", err.c_str());
                needsReinit_.store(true);
            }
            disarmShield();
            return;
        }
        if (activeOpId_.load() != opId) {
            disarmShield();
            return;
        }
        if (capBody.size() < 3U || capBody[0] >= kGxFailed) {
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
            continue;
        }

        if (callbacks_.onFingerDown)
            callbacks_.onFingerDown();

        if (capBody[1] < sensorCfg_[4] || capBody[2] < sensorCfg_[5]) {
            if (callbacks_.onCaptureFeedback)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::InsufficientArea);
            (void)waitForFingerUp(opId);
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            continue;
        }

        const uint8_t updParam[3] {0x01U, sensorCfg_[2], sensorCfg_[3]};
        std::vector<uint8_t> updBody;
        if (!sendCommand(kCmdEnrollUpdate, kSubDefault, updParam, sizeof(updParam), updBody, false, opId, &err) ||
            updBody.size() < 3U) {
            if (callbacks_.onFingerUp)
                callbacks_.onFingerUp();
            disarmShield();
            needsReinit_.store(true);
            return;
        }

        const uint8_t res = updBody[0];
        const uint8_t preOverlay = updBody[2];
        if (preOverlay > sensorCfg_[3]) {
            if (callbacks_.onCaptureFeedback && activeOpId_.load() == opId)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::Moved);
        } else if (res >= kGxFailed || res == 0x73U) {
            if (callbacks_.onCaptureFeedback && activeOpId_.load() == opId)
                callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
        } else {
            stage++;
            if (callbacks_.onEnrollProgress && activeOpId_.load() == opId)
                callbacks_.onEnrollProgress(opId, stage, maxEnrollStages_);
        }

        if (stage < maxEnrollStages_)
            (void)waitForFingerUp(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
    }

    if (stage < maxEnrollStages_ || activeOpId_.load() != opId) {
        disarmShield();
        return;
    }

    const uint8_t dupParam[3] {0x00U, sensorCfg_[4], sensorCfg_[5]};
    std::vector<uint8_t> dupBody;
    if (sendCommand(kCmdCheckDuplicate, kSubDefault, dupParam, sizeof(dupParam), dupBody, false, opId, nullptr) &&
        !dupBody.empty() &&
        dupBody[0] != kGxSuccess) {
        disarmShield();
        activeOpId_.store(0);
        activeMode_.store(OpMode::Idle);
        if (callbacks_.onEnrollFailed)
            callbacks_.onEnrollFailed(opId, "fingerprint is already enrolled on sensor");
        return;
    }

    const std::string tag = formatUserTag(uid, uuid);
    const std::vector<uint8_t> encodedFid = encodeFingerID(tid, tag);
    std::vector<uint8_t> commitBody;
    const bool committed =
        sendCommand(
            kCmdCommitEnroll, kSubDefault, encodedFid.data(), encodedFid.size(), commitBody, false, opId, &err) &&
        !commitBody.empty() &&
        commitBody[0] < kGxFailed;

    (void)queryFingerList(list);
    disarmShield();

    activeOpId_.store(0);
    activeMode_.store(OpMode::Idle);
    if (committed) {
        if (callbacks_.onEnrollCompleted)
            callbacks_.onEnrollCompleted(opId, encodedFid);
    } else if (callbacks_.onEnrollFailed) {
        callbacks_.onEnrollFailed(opId, err.empty() ? "Goodix MOC commit failed" : err);
    }
}

void NTIDGoodixMocSensor::runMatch(uint64_t opId) {
    std::lock_guard<std::mutex> lock(usbMutex_);
    // Interactive lock-screen match: power-button shield + green "want fingerprint".
    // Background match-any-user poll: white idle (green off, shield off).
    const bool interactive = (lastMatchUid_ != 0U && lastMatchUid_ != 0xFFFFFFFFU);
    const uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
    const bool redAlert = ledWhiteAfterRedNs_ && now < ledWhiteAfterRedNs_;
    if (interactive) {
        (void)setPowerButtonShield(true);
        if (!redAlert && !ledGreenActive_) {
            (void)setLedPayload(kLedGreen);
            ledGreenActive_ = true;
        }
    } else {
        if (!redAlert) {
            (void)setLedPayload(kLedWhite);
            ledWhiteAfterRedNs_ = 0;
            ledGreenActive_ = false;
        }
    }
    auto disarmShield = [this, interactive]() {
        if (interactive)
            (void)setPowerButtonShield(false);
    };

    const uint8_t capParam[3] {0x01U, sensorCfg_[10], sensorCfg_[11]};
    std::vector<uint8_t> capBody;
    std::string err;
    if (!sendCommand(kCmdCaptureData, kSubDefault, capParam, sizeof(capParam), capBody, true, opId, &err)) {
        disarmShield();
        if (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
            logMsg("match capture error: %s", err.c_str());
            needsReinit_.store(true);
        }
        return;
    }

    if (activeOpId_.load() != opId) {
        disarmShield();
        return;
    }
    if (capBody.size() < 3U || capBody[0] >= kGxFailed) {
        disarmShield();
        if (callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(opId, NTIDCaptureFeedback::PoorQuality);
        return;
    }

    if (callbacks_.onFingerDown)
        callbacks_.onFingerDown();

    if (capBody[1] == 0U || capBody[2] < 35U) {
        if (callbacks_.onCaptureFeedback)
            callbacks_.onCaptureFeedback(
                opId, capBody[1] == 0U ? NTIDCaptureFeedback::PoorQuality : NTIDCaptureFeedback::InsufficientArea);
        (void)waitForFingerUp(opId);
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        disarmShield();
        return;
    }

    const uint8_t nonce[kTemplateIdSize] {};
    std::vector<uint8_t> idBody;
    if (!sendCommand(kCmdIdentify, kSubDefault, nonce, sizeof(nonce), idBody, false, opId, &err) || idBody.empty()) {
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        disarmShield();
        if (activeOpId_.load() == opId && !stopWorker_.load() && !sleepRequested_.load()) {
            logMsg("identify error: %s", err.c_str());
            needsReinit_.store(true);
        }
        return;
    }

    if (activeOpId_.load() != opId) {
        if (callbacks_.onFingerUp)
            callbacks_.onFingerUp();
        disarmShield();
        return;
    }

    bool matched = false;
    if (idBody[0] == kGxSuccess && idBody.size() >= 10U) {
        const uint16_t fidSize = readU16LE(idBody.data() + 8);
        if (10U + static_cast<size_t>(fidSize) <= idBody.size()) {
            TemplateEntry entry {};
            uint32_t matchedUid = 0;
            uint8_t matchedUuid[16] {};
            if (parseTemplateEntry(idBody.data() + 10, fidSize, entry) &&
                parseUserTag(entry.payload.data(), entry.payload.size(), matchedUid, matchedUuid)) {
                bool inGallery = false;
                {
                    std::lock_guard<std::mutex> gLock(opMutex_);
                    for (const auto &g : matchGallery_) {
                        if (g.uid == matchedUid && memcmp(g.uuid, matchedUuid, 16) == 0) {
                            inGallery = true;
                            break;
                        }
                    }
                }
                if (inGallery) {
                    matched = true;
                    if (callbacks_.onMatchResult)
                        callbacks_.onMatchResult(opId, matchedUid, matchedUuid, nullptr);
                }
            }
        }
    }

    if (!matched) {
        ledRequest_.store(2);
        if (callbacks_.onNoMatch)
            callbacks_.onNoMatch(opId);
    }

    if (!matched && activeOpId_.load() == opId)
        (void)waitForFingerUp(opId);
    if (callbacks_.onFingerUp)
        callbacks_.onFingerUp();
    if (!matched && interactive) {
        (void)setLedPayload(kLedRed);
        ledGreenActive_ = false;
        ledWhiteAfterRedNs_ = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 2000000000ULL;
        ledRequest_.store(0);
    }
    // Background/unlocked match: assert white AFTER capture so the sensor's
    // capture-time green "waiting" shimmer does not linger.
    if (!interactive) {
        (void)setLedPayload(kLedWhite);
        ledLastWhiteNs_ = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        ledGreenActive_ = false;
    }
    disarmShield();
}

void NTIDGoodixMocSensor::workerLoop() {
    uint32_t backoffMs = 250U;
    while (!stopWorker_.load()) {
        // Keep the Windows Hello white idle LED asserted between operations;
        // never touch USB while a capture/identify is running.
        const uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        uint8_t want = ledRequest_.exchange(0);
        if (ledWhiteAfterRedNs_ && now < ledWhiteAfterRedNs_) {
            want = 0;  // let the red failure blink finish without white mixing in
        } else if (want == 0 && ledWhiteAfterRedNs_ && now >= ledWhiteAfterRedNs_) {
            want = 1;
            ledWhiteAfterRedNs_ = 0;
            ledGreenActive_ = false;
        } else if (want == 0 && !ledGreenActive_ && now - ledLastWhiteNs_ >= 1000000000ULL) {
            want = 1;
        }
        if (want && activeOpId_.load() == 0 &&
            (lastMatchUid_ == 0U || lastMatchUid_ == 0xFFFFFFFFU)) {
            std::unique_lock<std::mutex> lock(usbMutex_, std::try_to_lock);
            if (lock.owns_lock() && usb_.isOpen()) {
                if (want == 2) {
                    (void)setLedPayload(kLedRed);
                    ledWhiteAfterRedNs_ = now + 1200000000ULL;
                } else {
                    (void)setLedPayload(kLedWhite);
                    ledLastWhiteNs_ = now;
                    ledWhiteAfterRedNs_ = 0;
                }
            }
        }
        if (sleepRequested_.load()) {
            {
                std::lock_guard<std::mutex> lock(usbMutex_);
                shutdownHardware();
            }
            std::unique_lock<std::mutex> lock(opMutex_);
            opCv_.wait_for(lock, std::chrono::milliseconds(200), [this]() {
                return stopWorker_.load() || !sleepRequested_.load();
            });
            continue;
        }

        if (needsReinit_.load() || !usb_.isOpen()) {
            std::string err;
            bool ok = false;
            {
                std::lock_guard<std::mutex> lock(usbMutex_);
                shutdownHardware();
                ok = initHardware(&err);
            }
            if (ok) {
                needsReinit_.store(false);
                backoffMs = 250U;
            } else {
                logMsg("reinit failed: %s", err.c_str());
                std::unique_lock<std::mutex> lock(opMutex_);
                opCv_.wait_for(lock, std::chrono::milliseconds(backoffMs), [this]() {
                    return stopWorker_.load() || sleepRequested_.load();
                });
                backoffMs = std::min(backoffMs * 2U, 5000U);
                continue;
            }
        }

        uint64_t opId = 0;
        OpMode mode = OpMode::Idle;
        {
            std::unique_lock<std::mutex> lock(opMutex_);
            opCv_.wait_for(lock, std::chrono::milliseconds(200), [this]() {
                return stopWorker_.load() || sleepRequested_.load() || needsReinit_.load() || activeOpId_.load() != 0;
            });
            if (stopWorker_.load() || sleepRequested_.load() || needsReinit_.load())
                continue;
            opId = activeOpId_.load();
            mode = activeMode_.load();
            if (opId == 0 || mode == OpMode::Idle)
                continue;
        }

        if (mode == OpMode::Enroll) {
            runEnroll(opId);
        } else if (mode == OpMode::Match) {
            runMatch(opId);
        } else if (mode == OpMode::Presence) {
            usleep(100000U);
        }
    }
}

bool NTIDGoodixMocSensor::probeHardwareSummary(std::string &summaryOut, std::string *errorOut) const {
    NTIDGoodixMocSensor tmp;
    if (!tmp.initHardware(errorOut))
        return false;
    char buf[192];
    snprintf(buf,
             sizeof(buf),
             "goodixmoc usb=%04x:%04x fw=%s enrolled=%u/%u stages=%u",
             kGoodixVendorID,
             tmp.productID_,
             tmp.fwVersion_.c_str(),
             tmp.enrolledCount_,
             tmp.maxStoredPrints_,
             tmp.maxEnrollStages_);
    summaryOut = buf;
    tmp.shutdownHardware();
    return true;
}

static bool parseHex16(const std::string &hex, std::vector<uint8_t> &out) {
    if (hex.size() != 32U)
        return false;
    out.clear();
    for (size_t i = 0; i < 16U; i++) {
        unsigned int v = 0;
        if (sscanf(hex.c_str() + i * 2U, "%2x", &v) != 1)
            return false;
        out.push_back(static_cast<uint8_t>(v));
    }
    return true;
}

bool NTIDGoodixMocSensor::handleControlCommand(const std::string &cmd,
                                               const std::string &arg,
                                               std::string &replyOut) {
    if (cmd != "led")
        return false;
    std::vector<uint8_t> payload;
    if (arg == "idle") {
        std::vector<uint8_t> b3resp;
        std::string b3err;
        const uint8_t dummy = 0;
        (void)sendCommand(kCmdB3, 0x02U, &dummy, 1U, b3resp, false, 0, &b3err);
        payload.assign(kLedWhite, kLedWhite + 16);
        std::vector<uint8_t> resp;
        std::string err;
        const bool ok = usb_.isOpen() &&
                        sendCommand(kCmdLed, kSubDefault, payload.data(), payload.size(), resp, false, 0, &err) &&
                        !resp.empty() && resp[0] < kGxFailed;
        char buf[200];
        snprintf(buf, sizeof(buf), "led idle b3=0x%02x e9=0x%02x ok=%d err=%s\n",
                 b3resp.empty() ? 0xFFU : b3resp[0],
                 resp.empty() ? 0xFFU : resp[0],
                 ok ? 1 : 0,
                 err.c_str());
        replyOut = buf;
        return true;
    }
    if (arg == "green" || arg == "wait") {
        payload = {0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0};
    } else if (arg == "white" || arg == "idle") {
        payload = {0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0};
    } else if (arg == "red" || arg == "fail") {
        payload = {0x00, 0x04, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0, 0x03, 0, 0, 0};
    } else if (arg.rfind("raw=", 0) == 0 && parseHex16(arg.substr(4), payload)) {
        // raw 16-byte payload
    } else {
        replyOut = "usage: led green|white|red|raw=<32 hex chars>\n";
        return true;
    }
    std::unique_lock<std::mutex> lock(usbMutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
        replyOut = "led busy: match in progress\n";
        return true;
    }
    std::vector<uint8_t> resp;
    std::string err;
    const bool ok = usb_.isOpen() &&
                    sendCommand(kCmdLed, kSubDefault, payload.data(), payload.size(), resp, false, 0, &err) &&
                    !resp.empty() && resp[0] < kGxFailed;
    char buf[160];
    snprintf(buf,
             sizeof(buf),
             "led %s ok=%d resp=0x%02x err=%s\n",
             arg.c_str(),
             ok ? 1 : 0,
             resp.empty() ? 0xFFU : resp[0],
             err.c_str());
    replyOut = buf;
    return true;
}

bool NTIDGoodixMocSensor::runStandaloneTool(const std::string &tool,
                                            const std::string &arg,
                                            std::string &outputOut,
                                            std::string *errorOut) const {
    if (tool == "probe" || tool == "status" || tool == "version")
        return probeHardwareSummary(outputOut, errorOut);

    if (tool == "led") {
        NTIDGoodixMocSensor tmp;
        if (!tmp.initHardware(errorOut))
            return false;
        std::string reply;
        const bool ok = tmp.handleControlCommand("led", arg, reply);
        tmp.usb_.close();
        outputOut = reply;
        return ok;
    }

    if (tool == "reset") {
        NTIDGoodixMocSensor tmp;
        if (!tmp.initHardware(errorOut))
            return false;
        std::vector<uint8_t> body;
        bool ok = tmp.sendCommand(kCmdDeleteTemplate, kSubDeleteAll, nullptr, 0, body, false, 0, errorOut) &&
                  !body.empty() &&
                  (body[0] < kGxFailed || body[0] == kGxErrNoExist);
        tmp.shutdownHardware();
        if (!ok) {
            if (errorOut && errorOut->empty())
                *errorOut = "Goodix MOC storage reset failed";
            return false;
        }
        outputOut = "goodixmoc on-chip template storage cleared";
        return true;
    }

    if (errorOut)
        *errorOut = "supported Goodix MOC tools: probe, status, reset, led";
    return false;
}
