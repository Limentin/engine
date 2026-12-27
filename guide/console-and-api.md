# Console, API and Terraform

All three do the same thing: they change the config of a gateway that runs, after it was checked as a whole.

## The console

```bash
sudo limentin console
```

It prints an address for a browser on the same computer. For a gateway somewhere else, take the port along:

```bash
ssh -t -L 18499:127.0.0.1:18499 gateway.example.com sudo limentin console
```

You see what runs, look at live traffic and at each server, and can take one out. Every setting has its description next to it, and before something changes, the console shows which lines of the config become different. `--only-look` shows everything and changes nothing.

## For a team

The console can have an address of its own, where everybody comes with a key and may do what their role allows:

```bash
sudo limentin new console /etc/limentin/limentin.toml host=gateway.example.com contact=you@example.com admin=ann
sudo limentin key ann --file /etc/limentin/console-keys
sudo limentin reload
```

The second command shows the key of Ann, once. The console asks for it.

| Role | May |
|---|---|
| `viewer` | See everything. The config too, so keep secrets in files |
| `operator` | Also take servers out, change tables, empty caches, look at requests |
| `admin` | Also change the config |

`change_log` writes down who did what, and what was refused. `limentin changes` shows the last ones.

## The API

It is on the socket of the gateway, and on every route with `admin = true`.

```console
$ api() { sudo curl --silent --unix-socket /run/limentin/admin.sock "$@"; }
$ api http://gateway/config/pools/app
{…"servers":["127.0.0.1:3000","127.0.0.1:3001"]…}
$ api http://gateway/config/pools/app --request PUT --data '{"servers": ["10.0.0.1:80", "10.0.0.2:80"]}'
{…}
$ api http://gateway/config/save --request POST
…
```

| Request | Does |
|---|---|
| `GET /status` | What everything is doing |
| `GET /config`, `PUT /config` | The whole config, as text |
| `GET`, `PUT`, `DELETE /config/<setting>/<name>` | One part of it, as JSON. The rest of the file stays as it is, with its comments |
| The same with `?try` | Checks, and shows the config as it would be |
| `POST /config/save` | Writes the config in use into the file |
| `GET /history`, `POST /history/<number>` | The last configs, and back to one of them |
| `PATCH /pools/<pool>/servers/<address>` | `{"state": "drain"}`, `{"weight": 3}` |
| `GET /schema` | Every option, as a JSON Schema |

So that two people don't undo what the other one did, send the `ETag` of what you have read as `If-Match`. The commands of `limentin` show what the API says with `--json`.

## Terraform

```hcl
terraform {
  required_providers {
    limentin = { source = "Limentin/limentin" }
  }
}

provider "limentin" {
  address = "https://gateway.example.com"
}

resource "limentin_pool" "app" {
  name    = "app"
  servers = ["10.0.0.1:80", "10.0.0.2:80"]
}
```

There is a resource for each setting, and it can take over what is there already. The [documentation of the provider](https://github.com/Limentin/iac/tree/main/docs) has all of them.

Decide on one place where the config comes from. With Terraform or the API, a `reload` would bring back what the file says, unless everything is saved.
