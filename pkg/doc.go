/*
Package sniproxy implements a DNS server and an SNI/HTTP proxy, with an optional
transparent TPROXY mode and a companion DNS46 command.

It continues the [byosh] and [SimpleSNIProxy] projects. Upstream provenance and
local changes are recorded in UPSTREAM.md at the repository root.

# Prerequisites

The default normal mode uses ports 80, 443 and 53. On systems using
systemd-resolved, free port 53 first:

	sed -i 's/#DNS=/DNS=9.9.9.9/; s/#DNSStubListener=yes/DNSStubListener=no/' /etc/systemd/resolved.conf
	systemctl restart systemd-resolved

Transparent TPROXY mode is Linux-only and requires CAP_NET_ADMIN and
CAP_NET_RAW. Its normal HTTP/HTTPS/DNS listeners are not started.

# Installation

Pre-built binaries are available on the releases page, and the container image
is ghcr.io/lunzima/sniproxy:latest.

To install from source with Go:

	go install github.com/lunzima/sniproxy/v2/cmd/sniproxy@latest

The installer script sets up systemd and normal-mode listeners:

	bash <(curl -L https://raw.githubusercontent.com/lunzima/sniproxy/master/install.sh)

# Running

	sniproxy [flags]

	Flags:
	  -c, --config string   path to YAML configuration file
	      --defaultconfig   write the default config yaml file to stdout
	  -h, --help            help for sniproxy
	      --prof string     enable profiling: cpu, mem, block, mutex, trace, threadcreate, goroutine, goroutineleak, clock
	  -v, --version         show version info and exit

The configuration reference is cmd/sniproxy/config.defaults.yaml. Environment
overrides use the SNIPROXY_ prefix with double underscores between nested keys,
for example SNIPROXY_GENERAL__BIND_DNS_OVER_UDP=0.0.0.0:5555.

[byosh]: https://github.com/mosajjal/byosh
[SimpleSNIProxy]: https://github.com/ziozzang/SimpleSNIProxy
*/
package sniproxy
