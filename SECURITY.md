# Security

## You found a hole

Please tell us in private first: <https://github.com/Limentin/engine/security/advisories/new>. Only we see it there. Please don't open an issue about it, and don't try it on gateways of others.

It helps to know which version you used (`limentin --version`), the part of the config that matters, and what to send. A test or a few lines of a program are better than a long text.

What happens then:

1. Within a week, you hear whether we can see the same thing.
2. We repair it, and ask you to look at the repair if you like.
3. A new version comes out together with an advisory that says who is affected and what to do. It has your name, unless you don't want that.

If the hole is being used already, say so, and we do all of this as fast as we can.

## What counts

- Requests that get past rules, sign-in, limits or the filter for attacks because the gateway reads them in another way than the server.
- An answer, a session or a key that somebody gets who shouldn't.
- Few requests that make the gateway stop, or take far more memory or time than they should.
- A plugin that gets out of its sandbox, or a service unit, package or image that gives away more rights than it says.
- Mistakes in the console, the config API and the talk between gateways.

What is no hole: things that the config allows, attacks that the filter doesn't know yet (tell us in an issue, it is a list of patterns and never complete), and anything that needs the rights of the user `limentin` already.

## Which versions get repairs

The newest one. Before version 1.0, there are no others.

## How to check a download

Every file of a release is signed by the workflow that built it. [Install it](guide/install.md#is-it-really-ours) says how to check that.
