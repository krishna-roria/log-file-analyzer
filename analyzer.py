"""Log File Analyzer: parse server logs, count errors, top IPs."""
import re, sys
from collections import Counter

LOG_RE = re.compile(r'(?P<ip>\S+) .* \[(?P<time>[^]]+)\] "(?P<method>\w+) (?P<path>\S+) [^"]*" (?P<status>\d{3})')

def analyze(path):
    status, ips, paths, errors = Counter(), Counter(), Counter(), []
    with open(path) as f:
        for line in f:
            m = LOG_RE.search(line)
            if not m: continue
            d = m.groupdict()
            status[d['status']] += 1; ips[d['ip']] += 1; paths[d['path']] += 1
            if d['status'].startswith('5'): errors.append(line.strip())
    return status, ips, paths, errors

if __name__ == '__main__':
    s, ips, paths, err = analyze(sys.argv[1] if len(sys.argv) > 1 else 'sample.log')
    print('Status codes:', dict(s))
    print('Top IPs:', ips.most_common(5))
    print('Top paths:', paths.most_common(5))
    print(f'Server errors (5xx): {len(err)}')
