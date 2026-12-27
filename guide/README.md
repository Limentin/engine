# What Limentin is

Limentin is a gateway. It stands in front of your servers, takes what clients send, and decides what happens with it: which server gets it, who may come in, what is refused, what is kept for the next one who asks.

It is one program with one config file. There is no database, and it needs no other service.

| You have | It does |
|---|---|
| A site or an application | HTTPS with certificates that it gets by itself, HTTP/2 and HTTP/3, compression, a cache |
| Several servers | Shares requests between them, notices which ones work, and tries another one when one fails |
| An API | Checks keys and tokens, counts quotas, refuses what is too much |
| Something that isn't HTTP | TCP, UDP, DNS, MQTT and WebRTC, with the same rules |
| AI models | One address for all of them, with budgets and a second one when the first fails |
| Kubernetes | Works as the gateway of a cluster, with the Gateway API |

## Where to begin

1. [Install it](install.md). That takes a minute.
2. [Put a site behind it](first-site.md), first one to try things out, then a real one with HTTPS.
3. [Find a fault](find-a-fault.md): break something on purpose, and see how the gateway tells you.

If you have an `nginx.conf`, begin with [Coming from NGINX](from-nginx.md).

## Words

| Word | Means |
|---|---|
| **Virtual server** | What clients see: an address to listen on, and the names it answers for |
| **Route** | Which path goes where |
| **Rule** | Something that happens to a request or an answer, with or without a condition |
| **Pool** | Servers that can stand in for each other |

## About this guide

Every config in it is checked with the real program, and the first three chapters are run from beginning to end on a clean computer, each time something changes. If something doesn't work as it is written here, that is a mistake: please report it.
