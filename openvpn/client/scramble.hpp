//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2012- OpenVPN Inc.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// AtomSDK local patch (not part of upstream OpenVPN3).
//
// Packet "scramble" obfuscation, compatible with the server-side
// "scramble" XOR patch for OpenVPN 2.x. Enabled by a profile directive:
//
//   scramble xormask <mask>
//   scramble xorptrpos
//   scramble reverse
//   scramble obfuscate <mask>
//
// The transforms are applied to every packet right before it is handed to
// the transport and right after it is received from the transport (see
// ClientProto::Session in cliproto.hpp). The byte transforms are identical
// to the 3.6.1 based implementation previously shipped with AtomSDKTunnel.

#ifndef OPENVPN_CLIENT_SCRAMBLE_H
#define OPENVPN_CLIENT_SCRAMBLE_H

#include <cstddef>
#include <string>
#include <utility>

#include <openvpn/buffer/buffer.hpp>

namespace openvpn {

enum XORMethod
{
    NONE,
    XOR_MASK,
    XOR_PTR_POS,
    REVERSE,
    OBFUSCATE
};

struct Scramble
{
    XORMethod xormethod = NONE;
    size_t xormasklen = 0;
    std::string xormask;

    bool enabled() const
    {
        return xormethod != NONE;
    }
};

inline XORMethod scramble_method_from_string(const std::string &str)
{
    if (str == "xormask")
        return XOR_MASK;
    if (str == "xorptrpos")
        return XOR_PTR_POS;
    if (str == "reverse")
        return REVERSE;
    if (str == "obfuscate")
        return OBFUSCATE;
    return NONE;
}

namespace scramble_detail {

// XOR every byte with the mask, cycling through the mask.
inline void xor_mask(Buffer &buf, const std::string &mask, const size_t masklen)
{
    if (masklen == 0)
        return;
    unsigned char *b = buf.data();
    const size_t len = buf.size();
    for (size_t i = 0; i < len; ++i)
        b[i] ^= static_cast<unsigned char>(mask[i % masklen]);
}

// XOR every byte with its (1-based) position.
inline void xor_ptr_pos(Buffer &buf)
{
    unsigned char *b = buf.data();
    const size_t len = buf.size();
    for (size_t i = 0; i < len; ++i)
        b[i] ^= static_cast<unsigned char>(i + 1);
}

// Reverse all bytes except the first one (the opcode byte stays in place).
inline void reverse(Buffer &buf)
{
    const size_t len = buf.size();
    if (len > 2)
    {
        unsigned char *b = buf.data();
        size_t lo = 1;
        size_t hi = len - 1;
        while (lo < hi)
            std::swap(b[lo++], b[hi--]);
    }
}

} // namespace scramble_detail

// Apply the scramble transform to buf in place.
// readPacket == true  -> descramble a packet received from the server
// readPacket == false -> scramble a packet about to be sent to the server
inline void scrambleBuffer(Buffer &buf, const Scramble &scramble, const bool readPacket)
{
    using namespace scramble_detail;

    switch (scramble.xormethod)
    {
    case NONE:
        return;

    case XOR_MASK:
        xor_mask(buf, scramble.xormask, scramble.xormasklen);
        break;

    case XOR_PTR_POS:
        xor_ptr_pos(buf);
        break;

    case REVERSE:
        reverse(buf);
        break;

    case OBFUSCATE:
        if (readPacket)
        {
            xor_mask(buf, scramble.xormask, scramble.xormasklen);
            xor_ptr_pos(buf);
            reverse(buf);
            xor_ptr_pos(buf);
        }
        else
        {
            xor_ptr_pos(buf);
            reverse(buf);
            xor_ptr_pos(buf);
            xor_mask(buf, scramble.xormask, scramble.xormasklen);
        }
        break;
    }
}

} // namespace openvpn

#endif // OPENVPN_CLIENT_SCRAMBLE_H
