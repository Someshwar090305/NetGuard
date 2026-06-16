-- Named SQL queries for NetGuard rule-based detection.
-- Placeholders: window_start (ISO timestamp), thresholds from config.py

-- Rule 1: Port scan — single src_ip contacts many distinct dst_ports
-- name: port_scan
SELECT src_ip, COUNT(DISTINCT dst_port) AS distinct_ports
FROM packets
WHERE timestamp >= :window_start
  AND dst_port IS NOT NULL
GROUP BY src_ip
HAVING COUNT(DISTINCT dst_port) > :port_scan_threshold;

-- Rule 2a: SYN flood — count SYN-only packets per src_ip
-- name: syn_flood_syn_count
SELECT src_ip,
       SUM(CASE
           WHEN tcp_flags LIKE '%SYN%' AND tcp_flags NOT LIKE '%ACK%'
           THEN 1 ELSE 0
       END) AS syn_only_count,
       SUM(CASE
           WHEN tcp_flags LIKE '%SYN%' AND tcp_flags LIKE '%ACK%'
           THEN 1 ELSE 0
       END) AS syn_ack_count
FROM packets
WHERE timestamp >= :window_start
  AND protocol = 'TCP'
GROUP BY src_ip
HAVING syn_only_count > :syn_flood_threshold;

-- Rule 3a: DNS flood — excessive DNS queries from one src_ip
-- name: dns_flood
SELECT src_ip, COUNT(*) AS dns_count
FROM packets
WHERE timestamp >= :window_start
  AND protocol = 'DNS'
GROUP BY src_ip
HAVING COUNT(*) > :dns_flood_threshold;

-- Rule 3b: DNS tunneling — unusually long query names
-- name: dns_tunnel
SELECT DISTINCT src_ip, dns_query, LENGTH(dns_query) AS query_len
FROM packets
WHERE timestamp >= :window_start
  AND protocol = 'DNS'
  AND dns_query IS NOT NULL
  AND LENGTH(dns_query) > :dns_tunnel_len;
