# Broker setup (TLS + auth)
```bash
cd deploy/mosquitto
./gen_certs.sh                                   # local CA + server cert
docker run --rm eclipse-mosquitto mosquitto_passwd -c -b passwd gateway change-me
cd .. && docker compose up
```
Edit credentials and `SE_HMAC_KEY` before anything that isn't a local demo.
