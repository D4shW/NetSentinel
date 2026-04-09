#!/bin/bash
iptables -A INPUT -s 91.240.118.50 -j DROP
iptables -A INPUT -s 198.51.100.11 -j DROP
iptables -A INPUT -s 198.51.100.10 -j DROP
iptables -A INPUT -s 91.240.118.51 -j DROP
iptables -A INPUT -s 203.0.113.50 -j DROP
iptables -A INPUT -s 203.0.113.51 -j DROP
iptables -A INPUT -s 45.33.32.156 -j DROP
iptables -A INPUT -s 109.70.100.30 -j DROP
