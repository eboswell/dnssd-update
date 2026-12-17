---
title: "Update to RFC 6763 (DNS-Based Service Discovery)"
abbrev: "TODO - Abbreviation"
category: info

docname: draft-boswell-dnssd-update-latest
submissiontype: IETF  # also: "independent", "editorial", "IAB", or "IRTF"
number:
date:
consensus: true
v: 3
area: "Internet"
workgroup: "Extensions for Scalable DNS Service Discovery"
keyword:
 - next generation
 - unicorn
 - AI-native
venue:
  group: "Extensions for Scalable DNS Service Discovery"
  type: "Working Group"
  mail: "dnssd@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/dnssd/"
  github: "eboswell/dnssd-update"
  latest: "https://eboswell.github.io/dnssd-update/draft-boswell-dnssd-update.html"

author:
 -
    fullname: "Elizabeth Boswell"
    organization: University of Glasgow
    email: "e.boswell.2@research.gla.ac.uk"

normative:
  RFC6763:
  RFC6106:
  RFC8106:

informative:
  RFC2132:
  RFC3397:
  RFC6303:
  RFC7534:
  RFC9665:
...

--- abstract

DNS-Based Service Discovery (DNS-SD) allows for automatic discovery of services on the local network, using unicast DNS or multicast DNS (mDNS).
The current DNS-SD process, specified in {{RFC6763}}, is vulnerable to service discovery hijacking by a malicious AS112 operator {{RFC7534}}.
We present the problem and propose modifications that remove the risk.
--- middle

# Introduction {#intro}

DNS-SD follows a four-step process to discover services on the local network - Domain Enumeration, Service Instance Enumeration, Service Instance Resolution, and accessing the service.
The full process, based on examples in {{RFC6763}}, is shown in {{fig-dnssd-process}}.

~~~ aasvg
{::include art/dnssd-process.ascii-art}
~~~
{: #fig-dnssd-process title="DNS-SD Process" }


## Domain Enumeration (Discovery of Browsing and Registration Domains)
This step discovers the domain suffix used for the query sent in the next step (Service Instance Enumeration).
It involves sending PTR queries of the form

    b._dns-sd._udp.<domain>.
    db._dns-sd._udp.<domain>.
    r._dns-sd._udp.<domain>.
    dr._dns-sd._udp.<domain>.
    lb._dns-sd._udp.<domain>.

where a query with the `b` subdomain returns a list of domains for browsing, `db` returns the recommended default from the list, and `lb` returns a single domain for applications that don't provide choices between browsing domains. The `r` and `dr` subdomains are the equivalents for registration domains.

RFC 6763 states that "the `<domain>` part of the Domain Enumeration query name may be "local." (meaning "perform the query using link-local multicast") or it may be learned through some other mechanism, such as the DHCP "Domain" option (option code 15) {{RFC2132}}, the DHCP "Domain Search" option (option code 119) {{RFC3397}}, or IPv6 Router Advertisement Options {{RFC6106}}."

"The `<domain>` part of the query name may also be derived a different  way, from the host's IP address.
The host takes its IP address and calculates the logical AND of that address and its subnet mask, to derive the 'base' address of the subnet (the 'network address' of that subnet, or, equivalently, the IP address of the 'all-zero' host address on that subnet).
It then constructs the conventional DNS "reverse mapping" name corresponding to that base address, and uses that as the `<domain>` part of the name for the queries described above.
For example, if a host has the address 192.168.12.34, with the subnet mask 255.255.0.0, then the 'base' address of the subnet is 192.168.0.0, and to discover the recommended automatic browsing domain(s) for devices on this subnet, the host issues a DNS PTR query for the name "`lb._dns-sd._udp.0.0.168.192.in-addr.arpa.`". "

## Service Instance Enumeration (Browsing)
A network can contain multiple hosts that provide a service (instances).
To find these instances, the client a PTR query of the form

    _<service name>._tcp|_udp.<domain>

where \<service name\> is the name of the service (e.g., IPP for Internet Printing Protocol), \<domain\> is the domain received through Domain Enumeration, and the subdomain '\_tcp' is used for TCP-based services ('\_udp' is used for other services).
The response maps the query name to domains of the form

    <instance name>.<_service name>._tcp|_udp.<domain>

where \<instance name\> is a human-readable name for the instance.

## Service Instance Resolution
In Service Instance Resolution, the client issues SRV and TXT queries for the name(s) returned in Service Instance Enumeration.
SRV queries are used to discover the hostname and port number of the instance, and TXT queries are used to retrieve supplementary information about the instance.

## Accessing the service
Finally, the client resolves the hosetname returned in Service Instance Resolution, and accesses the service.

# Problem: Risk of Hijacking by AS112 Operator
A security issue occurs when the `<domain>` is a reverse mapping for an RFC 1918 private address.
The client has no way of knowing whether the local DNS serves this zone.
Local resolvers should not forward queries for reverse mappings of RFC 1918 private addresses to the public DNS, regardless of whether they serve the zone, because they are locally served DNS zones {{RFC6303}}.
However, empirical measurements [TODO] show that not all resolvers follow this guidance.

To reduce the load that such leaked queries for locally served zones places on the public DNS, the AS112 network was created.
AS112 servers are the delegated nameservers for reverse mappings of RFC 1918 private addresses, alongside other locally-served zones {{RFC7534}}.
AS112 is an uncoordinated, volunteer-run anycast network.
 Any BGP speaker can contribute to AS112 by setting up a DNS server and announcing the AS112 anycast prefixes, according to the instructions in {{RFC7534}}.

If a network leaks reverse mapping queries for RFC1918 private addresses to the public DNS, they can thus ultimately end up at an AS112 server, which could be provided by an unknown third party.
This includes DNS-SD Domain Enumeration queries, provided they use reverse mappings of RFC 1918 private addresses, or other zones delegated to AS112 (e.g., home.arpa) as the \<domain\> in DNS-SD Domain Enumeration.
A recent analysis of traffic at three AS112 sites showed that 18.16% of DNS messages received were Domain Enumeration queries under RFC1918 reverse mappings.

Because AS112 is volunteer-run and uncoordinated, a malicious AS112 operator could take advantage of Domain Enumeration queries, return a malicious Browsing Domain, and hijack service discovery, as shown in {{fig-dnssd-spoofing}}. If the client does not authenticate the service through an out of band mechanism, this allows the AS112 operator to spoof a service.

~~~ aasvg
{::include art/dnssd-spoofing.ascii-art}
~~~
{: #fig-dnssd-spoofing title="DNS-SD spoofing" }

# Solutions
There several ways to prevent this security issue.

## Option 1: New Router Advertisment Option
In this solution, we propose

1. deprecating the use of Domain Enumeration using automatically derived suffixes (i.e., reverse mappings, domains learned from DHCP or RA).

2. Creating a new IPv6 DNS Router Advertisement (RA) option that contains a list of browsing domains, similar to the existing advertisements containing recursive server addresses and the DNS search list {{RFC8106}}. This will replace Browsing Domain discovery for all cases except those where a system is explicitly configured to perform Domain Enumeration via a pre-configured domain.
This also deprecates the use of r|dr.\_dns-sd.\<domain\>, as this has been obsoleted by SRP {{RFC9665}}.

Analogous to {{RFC8106}}, the option will have the following format

~~~
      0                   1                   2                   3
      0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |     Type      |     Length    |           Reserved            |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |                           Lifetime                            |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     |                                                               |
     :                      Browsing Domains                         :
     |                                                               |
     +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
~~~
where Type is an 8-bit identifier, Length is the length of the option, Lifetime is the amount of time these browsing domains may be used, and Browsing Domains is the list of browsing domains.

## Option 2: Removing the reverse mapping default domain
In this solution, we propose deprecating the option of using reverse mappings as the "bootstrap domain" in Domain Enumeration.
All other parts of the DNS-SD process will remain unchanged.


# Conventions and Definitions

{::boilerplate bcp14-tagged}


# Security Considerations {#security}

This document proposes a solution to a security issue with {{RFC6763}}.

# IANA Considerations {#iana}

This document has no IANA actions.


--- back

# Acknowledgments
{:numbered="false"}

TODO acknowledge.
