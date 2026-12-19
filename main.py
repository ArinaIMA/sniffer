import socket
import struct
import argparse
import time
import select
import signal
import sys
import ipaddress
from datetime import datetime

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_ARP = 0x0806

def mac_address(data):
    return ':'.join(f'{b:02x}' for b in data)

def format_flags(flags):
    result = ''

    flag_names = [
        (0x01, 'F'),
        (0x02, 'S'),
        (0x04, 'R'),
        (0x08, 'P'),
        (0x10, '.'),
        (0x20, 'U'),
        (0x40, 'E'),
        (0x80, 'W')
    ]

    for mask, symbol in flag_names:
        if flags & mask:
            result += symbol

    return f'[{result}]' if result else '[]'

def hex_dump(data):
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]

        hex_part = ' '.join(f'{b:02x}' for b in chunk)
        ascii_part = ''.join(
            chr(b) if 32 <= b <= 126 else '.'
            for b in chunk
        )

        print(f'{offset:04x}  {hex_part:<47}  {ascii_part}')


def parse_packet(data):
    result = {
        'proto': 'UNKNOWN',
        'src': '?',
        'dst': '?',
        'info': '',
        'details': [],
        'ip_src': None,
        'ip_dst': None,
        'sport': None,
        'dport': None,
        'transport': None
    }

    if len(data) < 14:
        return result

    dst_mac = mac_address(data[0:6])
    src_mac = mac_address(data[6:12])

    eth_type = struct.unpack('!H', data[12:14])[0]

    result['details'].append(
        f'Ethernet: src={src_mac} dst={dst_mac} '
        f'type=0x{eth_type:04x}'
    )

    result['src'] = src_mac
    result['dst'] = dst_mac
    result['proto'] = f'ETH(type=0x{eth_type:04x})'

    offset = 14

    # IPv4
    if eth_type == ETH_P_IP:
        if len(data) < offset + 20:
            return result

        first_byte = data[offset]

        version = first_byte >> 4
        ihl = (first_byte & 0x0F) * 4

        if version != 4 or ihl < 20:
            return result

        if len(data) < offset + ihl:
            return result

        header = data[offset:offset + ihl]

        total_length = struct.unpack('!H', header[2:4])[0]
        identification = struct.unpack('!H', header[4:6])[0]
        flags_fragment = struct.unpack('!H', header[6:8])[0]

        flags = (flags_fragment >> 13) & 7
        fragment_offset = flags_fragment & 0x1FFF

        ttl = header[8]
        protocol = header[9]

        checksum = struct.unpack('!H', header[10:12])[0]

        src_ip = socket.inet_ntop(
            socket.AF_INET, header[12:16]
        )
        dst_ip = socket.inet_ntop(
            socket.AF_INET, header[16:20]
        )
        result['ip_src'] = src_ip
        result['ip_dst'] = dst_ip
        result['src'] = src_ip
        result['dst'] = dst_ip

        flag_names = []
        if flags & 2:
            flag_names.append('DF')

        if flags & 1:
            flag_names.append('MF')

        flag_text = ','.join(flag_names) if flag_names else '0'

        result['details'].append(
            f'IPv4: src={src_ip} dst={dst_ip} '
            f'ttl={ttl} proto={protocol} len={total_length} '
            f'id=0x{identification:04x} '
            f'flags={flag_text} frag={fragment_offset} '
            f'cksum=0x{checksum:04x}'
        )

        result['proto'] = f'IPv4(proto={protocol})'
        offset += ihl

        if fragment_offset != 0:
            return result

        packet_end = min(
            len(data),
            14 + total_length
        )

    # IPv6
    elif eth_type == ETH_P_IPV6:
        if len(data) < offset + 40:
            return result

        header = data[offset:offset + 40]

        version_flow = struct.unpack('!I', header[:4])[0]
        version = version_flow >> 28
        flow_label = version_flow & 0xFFFFF

        if version != 6:
            return result


        payload_length = struct.unpack('!H', header[4:6])[0]
        next_header = header[6]
        hop_limit = header[7]

        src_ip = socket.inet_ntop(
            socket.AF_INET6, header[8:24]
        )

        dst_ip = socket.inet_ntop(
            socket.AF_INET6, header[24:40]
        )

        result['ip_src'] = src_ip
        result['ip_dst'] = dst_ip
        result['src'] = src_ip
        result['dst'] = dst_ip

        result['details'].append(
            f'IPv6: src={src_ip} dst={dst_ip} '
            f'hop_limit={hop_limit} nh={next_header} '
            f'payload_len={payload_length} '
            f'flow_label=0x{flow_label:05x}'
        )

        result['proto'] = f'IPv6(nh={next_header})'

        offset += 40
        packet_end = min(
            len(data),
            offset + payload_length
        )

    else:
        return result

    # TCP
    if protocol == 6 if eth_type == ETH_P_IP else next_header == 6:
        if packet_end < offset + 20:
            return result

        tcp = data[offset:packet_end]

        sport, dport, seq, ack = struct.unpack(
            '!HHII', tcp[:12]
        )

        data_offset = (tcp[12] >> 4) * 4

        if data_offset < 20 or len(tcp) < data_offset:
            return result

        flags = tcp[13]

        window = struct.unpack('!H', tcp[14:16])[0]
        checksum = struct.unpack('!H', tcp[16:18])[0]

        flag_text = format_flags(flags)

        result['proto'] = 'TCP'
        result['transport'] = 'tcp'
        result['sport'] = sport
        result['dport'] = dport

        if ':' in result['ip_src']:
            result['src'] = f'[{result["ip_src"]}]:{sport}'
            result['dst'] = f'[{result["ip_dst"]}]:{dport}'
        else:
            result['src'] = f'{result["ip_src"]}:{sport}'
            result['dst'] = f'{result["ip_dst"]}:{dport}'

        result['info'] = flag_text

        result['details'].append(
            f'TCP: sport={sport} dport={dport} '
            f'seq={seq} ack={ack} flags={flag_text} '
            f'win={window} cksum=0x{checksum:04x}'
        )


    # UDP
    elif protocol == 17 if eth_type == ETH_P_IP else next_header == 17:
        if packet_end < offset + 8:
            return result

        udp = data[offset:offset + 8]

        sport, dport, length, checksum = struct.unpack(
            '!HHHH', udp
        )

        result['proto'] = 'UDP'
        result['transport'] = 'udp'
        result['sport'] = sport
        result['dport'] = dport

        if ':' in result['ip_src']:
            result['src'] = f'[{result["ip_src"]}]:{sport}'
            result['dst'] = f'[{result["ip_dst"]}]:{dport}'
        else:
            result['src'] = f'{result["ip_src"]}:{sport}'
            result['dst'] = f'{result["ip_dst"]}:{dport}'

        result['details'].append(
            f'UDP: sport={sport} dport={dport} '
            f'len={length} cksum=0x{checksum:04x}'
        )

    return result





# Фильтрация
def check_filter(packet, args):

    if args.proto and packet['transport'] != args.proto:
        return False

    if args.host:
        if packet['ip_src'] != args.host and \
           packet['ip_dst'] != args.host:
            return False

    if args.port:
        if packet['sport'] != args.port and \
           packet['dport'] != args.port:
            return False

    return True





# Запись PCAP
class PcapWriter:
    def __init__(self, filename):
        self.file = open(filename, 'wb')

        header = struct.pack(
            '<IHHIIII',
            0xa1b2c3d4,
            2,
            4,
            0,
            0,
            65535,
            1
        )

        self.file.write(header)
        self.file.flush()

    def write_packet(self, data, timestamp):
        seconds = int(timestamp)
        microseconds = int(
            (timestamp - seconds) * 1_000_000
        )

        packet_header = struct.pack(
            '<IIII',
            seconds,
            microseconds,
            len(data),
            len(data)
        )

        self.file.write(packet_header)
        self.file.write(data)
        self.file.flush()

    def close(self):
        self.file.close()


def main():

    parser = argparse.ArgumentParser(
        description='Simple network packet sniffer'
    )

    parser.add_argument(
        '-i', '--interface',
        dest='interfaces',
        action='append',
        required=True,
        help='Network interface'
    )

    parser.add_argument(
        '-w',
        help='Save packets to PCAP file'
    )

    parser.add_argument(
        '-c',
        type=int,
        default=0,
        help='Number of packets to capture'
    )

    parser.add_argument(
        '-v',
        action='store_true',
        help='Verbose mode'
    )

    parser.add_argument(
        '-x',
        action='store_true',
        help='Hex dump'
    )

    parser.add_argument(
        '--proto',
        choices=['tcp', 'udp']
    )

    parser.add_argument(
        '--host'
    )

    parser.add_argument(
        '--port',
        type=int
    )

    parser.add_argument(
        'expression',
        nargs='?',
        help='tcpdump-style expression (not implemented)'
    )

    args = parser.parse_args()

    if args.c < 0:
        parser.error('-c must be non-negative')

    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error('--port must be between 1 and 65535')

    if args.host:
        try:
            args.host = str(ipaddress.ip_address(args.host))
        except ValueError:
            parser.error('--host must be a valid IP address')

    if args.expression:
        parser.error(
            'tcpdump-style EXPRESSION is not implemented'
        )

    sockets = []
    socket_to_iface = {}

    try:
        for iface in args.interfaces:
            sock = socket.socket(
                socket.AF_PACKET,
                socket.SOCK_RAW,
                socket.htons(ETH_P_ALL)
            )
            sock.bind((iface, 0))
            sockets.append(sock)
            socket_to_iface[sock] = iface

    except PermissionError:
        print(
            'Error: root privileges or CAP_NET_RAW required',
            file=sys.stderr
        )
        return 1

    except OSError as error:
        print(f'Error: {error}', file=sys.stderr)
        for sock in sockets:
            sock.close()

        return 1


    writer = PcapWriter(args.w) if args.w else None
    captured = 0
    running = True

    def stop_handler(signum, frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, stop_handler)
    print('Sniffer started. Press Ctrl+C to stop.', flush=True)

    try:
        while running:
            ready, _, _ = select.select(sockets, [], [], 1)

            for sock in ready:
                if not running:
                    break
                try:
                    data, address = sock.recvfrom(65535)
                except OSError:
                    continue

                timestamp = time.time()
                packet = parse_packet(data)
                if not check_filter(packet, args):
                    continue
                captured += 1

                current_time = datetime.fromtimestamp(
                    timestamp
                ).strftime('%H:%M:%S.%f')

                iface = socket_to_iface[sock]

                line = (
                    f'{current_time} {iface} '
                    f'{packet["proto"]} '
                    f'{packet["src"]} > {packet["dst"]} '
                    f'{len(data)} {packet["info"]}'
                )
                print(line, flush=True)
                if args.v:
                    for detail in packet['details']:
                        print(f'    {detail}', flush=True)

                if args.x:
                    hex_dump(data)

                if writer:
                    writer.write_packet(data, timestamp)

                if args.c and captured >= args.c:
                    running = False
                    break

    finally:

        if writer:
            writer.close()

        for sock in sockets:
            sock.close()

        print(
            f'\nSniffer stopped. Captured packets: {captured}'
        )

    return 0

if __name__ == '__main__':
    sys.exit(main())