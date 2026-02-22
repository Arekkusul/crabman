---
name: hello-world
version: 1.0.0
description: A simple greeting skill that says hello
metadata:
  openclaw:
    requires:
      bins: []
      env: []
---

# Hello World Skill

A safe, minimal skill that greets the user.

## Tools

### hello_greet

Says hello to the user.

**Parameters:**
- `name` (string, required): The name to greet

**Example:**
```
hello_greet({ name: "Alice" })
// Returns: "Hello, Alice!"
```
