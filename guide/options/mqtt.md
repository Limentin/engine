<!-- Made by guide/options.py. Change the descriptions in the code instead. -->

# `[[mqtt]]`

Connected devices that speak MQTT, and their brokers.

- **`name`** (required, text): Its name, for logs and routes.
- **`listen`** (text or list of text): Where devices come in. None for one that is only behind a route.
- **`enabled`** (yes or no): With `false`, it takes no devices. Without it: `true`.
- **`pool`** (text): The brokers.
- **`same_broker_by`** (one of `client`, `user`): What leads a device to its broker. Without it: `"client"`.
- **`passwords`** (text): A file as `htpasswd -B` writes it.
- **`tokens`** (text): The name of `tokens`, which devices send as their password.
- **`client_is`** (text): The only name that a device may use, such as `${tls.client_name}`.
- **`broker_login`** (table): What brokers hear instead of the name and the password of the device.
  - **`user`** (required, text): The name, such as `gateway-${mqtt.client}`.
  - **`password_file`** (text): A file with the password.
- **`groups`** (list of table): What devices may do. The first that fits counts, and one that fits none is refused.
  - **`name`** (required, text): Its name, for logs.
  - **`when`** (text): Which devices, such as `mqtt.client starts_with 'sensor-'`.
  - **`publish`** (list of text): Topics that they may write to. Without it, all.
  - **`subscribe`** (list of text): Topics that they may listen to. Without it, all.
  - **`messages_per_second`** (whole number): The most messages in a second. The gateway then reads slower.
  - **`largest_message_bytes`** (whole number): The longest message.
  - **`refused_messages`** (one of `drop`, `disconnect`): What happens after a message on another topic. Without it: `"drop"`.
- **`policies`** (list of text): Names of `policies` whose rules come before its own.
- **`rules`** (list of table): They run once, when a device has said who it is. [Its options](rule.md).
- **`connections`** (whole number): The most devices at the same time.
- **`connections_per_second`** (whole number): The most new devices in a second.
- **`silence_seconds`** (whole number): For devices that don't promise to say something in time. Without it: `3600`.
- **`drain_seconds`** (whole number): Devices leave a broker one after the other in this time. Without it: `60`.
- **`largest_message_bytes`** (whole number): The longest message. Without it: `262144`.
