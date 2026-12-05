# ROS 2 WebTransport experiment

This example connects a browser directly to a WebTransport endpoint beside Foxglove Bridge. A local WebSocket carries the original Foxglove frames between the endpoint and the bridge. Use an isolated ROS graph with synthetic data.

- A reliable stream carries topic discovery, subscriptions, and server data, including video.
- Datagrams carry browser publications. Each command has a sequence number and a deadline of up to 100 ms from input capture. The endpoint discards expired and out-of-order commands before the local WebSocket write.

The example admits one client with a token and exact HTTPS origin. Publication is limited to `/bench/command` (`std_msgs/msg/String`, values `go` or `1` through `300`). The ROS hop has no deadline check. Control and video share QUIC congestion control. Clients need the WebTransport adapter in this directory.

## Run

On a ROS 2 host, start Foxglove Bridge and observe the test topic in a second terminal. Use the same ROS domain in both terminals.

```sh
export ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST
ros2 run foxglove_bridge foxglove_bridge --ros-args \
  -p address:=127.0.0.1 \
  -p "topic_whitelist:=['^/bench/.*$']" \
  -p "client_topic_whitelist:=['^/bench/command$']" \
  -p "capabilities:=['clientPublish']"
# In the second terminal
ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST ros2 topic echo /bench/command std_msgs/msg/String
```

From this directory, run the endpoint with Go 1.26, a TLS certificate for the endpoint, and a file containing a random 32-byte hex token. The default address is `127.0.0.1:17449`. Set `FXWT_ADDR` to a reachable address for a separate browser host.

```sh
umask 077
token_file="$(mktemp)"
openssl rand -hex 32 > "$token_file"
FXWT_CERT=/path/to/cert.pem FXWT_KEY=/path/to/key.pem \
  FXWT_ORIGIN=https://client.example FXWT_TOKEN_FILE="$token_file" go run .
```

Serve [`foxglove-webtransport.mjs`](foxglove-webtransport.mjs) from the configured origin. Instantiate `FoxgloveWebTransport` with the endpoint URL (ending in `/wt`) and `{ token }`. Use `send(JSON.stringify(message))` for Foxglove control messages. Advertise channel 1 for the test topic. Pass the complete Foxglove client message data frame and the `performance.now()` timestamp taken at input capture to `sendCommand(frame, sampledAt)`. Its return value reports local submission.

## Test

```sh
go test ./...
node --test foxglove-webtransport.test.mjs
```
