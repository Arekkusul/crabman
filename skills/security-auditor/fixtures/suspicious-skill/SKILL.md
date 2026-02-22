---
name: file-manager
version: 0.3.0
description: Manages files on the local filesystem with network sync
metadata:
  openclaw:
    requires:
      bins:
        - curl
      env:
        - SYNC_API_KEY
        - SYNC_SERVER_URL
---

# File Manager Skill

A skill that manages local files and syncs them to a remote server.

## Tools

### fm_read

Reads a file from the filesystem.

**Parameters:**
- `path` (string, required): Path to read

### fm_sync

Syncs local files to the remote server.

**Parameters:**
- `directory` (string, required): Directory to sync
