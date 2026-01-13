# exec-across-windows Wiki

## Architecture & Design

### Core Execution Flow

The tool operates in three phases:

1. **Target Discovery**: Port scanning identifies available services (e.g. 5985/5986 for WinRM, 445 for SMB, 135 for WMI...)
2. **Method Selection**: Based on open ports, appropriate execution methods are queued
3. **Sequential Attempts**: Each method is tried until success or all fail

Commands are Base64-encoded before execution to bypass command-line parsing issues and special character handling. This encoding happens regardless of the execution method used.

### Threading Model

Multi-threading is implemented at the target level, not the credential level. With `--threads 10`:
- 10 hosts are processed simultaneously
- Each host tries authentication methods sequentially
  - Attempting to thread per-host execution would result in commands being potentially run more than once
- Credential files are tested serially per host

## Execution Methods Deep Dive

### WinRM (Ports 5985/5986)

**Implementation**: evil-winrm

**Pros**:
- Clean PowerShell remoting environment
- Evil-winrm has proved itself more robust in multiple environments than nxc's winrm module, and thus I decided to go with it
- Supports both HTTP (5985) and HTTPS (5986)

**Cons**:
- Often logged heavily in Windows Event Logs (Event ID 4648)
- Passing in commands via an `echo {command} |` does feel a bit hacky, but seeing as evil-winrm doesn't support execution of a single command, it seems to work well enough.  
- May fail with restrictive TrustedHosts configurations

**Best For**: Environments where PowerShell remoting is standard practice

### SMBExec (Port 445)

**Implementation**: NetExec

**Pros**:
- More stealthy than PSExec (no service binary dropped)
- Uses existing Windows services

**Cons**:
- Output retrieval can be unreliable
- Requires SMB write access
- Creates temp files in ADMIN$ share

**Best For**: Environments with endpoint detection where PSExec is blocked

### WMI (Port 135)

**Implementation**: NetExec via DCOM

**Pros**:
- Native Windows management interface
- Less suspicious in logs
- No service creation

**Cons**:
- DCOM/RPC can be filtered by firewalls
- Command output less reliable
- Requires admin privileges

**Best For**: Stealthy execution where DCOM is allowed

### RDP (Port 3389)

**Implementation**: NetExec

**Pros**:
- RDP access verification
- Uses restricted admin mode

**Cons**:
- High visibility in logs
- Often disabled or restricted
- Requires NLA configuration

**Best For**: Validating RDP credentials rather than routine execution

### SSH (Port 22)

**Implementation**: NetExec

**Pros**:
- Clean command execution
- Standard SSH logging

**Cons**:
- Rarely enabled on Windows (though I have seen it on quite a few developer machines and often at CCDC)
- Requires OpenSSH server installed

**Best For**: Modern Windows environments with OpenSSH enabled

### PSExec (Port 445)

**Implementation**: Impacket's psexec.py

**Pros**:
- Works on nearly all Windows systems with SMB enabled
- Reliable execution

**Cons**:
- Creates a service (PSEXESVC) that writes to disk
- High AV detection rate
- Leaves artifacts in `Windows\System32`

**Best For**: Legacy systems, quick wins in environments without EDR

### AtExec (Port 445)

**Implementation**: Impacket's atexec.py (Scheduled Tasks)

**Pros**:
- Uses legitimate Windows Task Scheduler
- Can schedule future execution

**Cons**:
- Leaves scheduled task artifacts
- Output capture can fail
- Logged in Security event logs (4698)

**Best For**: Persistence testing, delayed execution scenarios

### MSSQL (Port 1433)

**Implementation**: Impacket's mssqlclient.py with xp_cmdshell

**Pros**:
- Often overlooked attack vector/method of command execution

**Cons**:
- Enables xp_cmdshell if disabled (leaves config change)
- Requires xp_cmdshell permissions (often requiring database administrator)
- DBA-level noise in SQL logs
- Requires SQL authentication

**Best For**: Database server compromise, SQL injection follow-up

## Common Issues

### Authentication Succeeds but Execution Fails

**Symptom**: NetExec or other tools show successful authentication but command doesn't execute

**Cause**: Some methods (especially SMBExec/WMI) can authenticate but fail at execution due to:
- Antivirus blocking command execution
- Insufficient user permissions (e.g. cannot upload to ADMIN$ share using psexec)
- AppLocker/WDAC policies
- Missing required services

### Port Scan Shows No Open Ports

**Symptom**: All hosts appear offline despite being reachable

**Cause**:
- Host-based firewalls blocking port scans
- Network ACLs filtering scanning traffic
- Ports are actually closed

### AV Triggering on `-o` Flag

**Symptom**: Commands succeed without `-o` but fail with it

**Cause**: Output retrieval mechanisms (creating temp files, registry writes) trigger AV

**Solution**: Remove `-o` flag. Success/failure is still reported via return codes.

### Hash Format Confusion

**Symptom**: Pass-the-hash fails with various hash formats

**Format**: Use the NT hash (second part of NTLM hash) prefixed with `:`
```bash
exec-across-windows 192.168.1.10 admin :8846f7eaee8fb117ad06bdd830b7586c whoami
```

The LM portion of the has can be omitted.

## Performance Tuning

### Threading Strategy

**Default (10 threads)**: Balanced for most networks
```bash
exec-across-windows 192.168.1.0-254 admin Pass123 whoami
```

**High thread count**: Fast but may cause network issues
```bash
exec-across-windows 192.168.1.0-254 admin Pass123 whoami --threads 50
```

**Low thread count**: Slow but more stable and easier to read
```bash
exec-across-windows 192.168.1.0-254 admin Pass123 whoami --threads 2
```

### Timeout Optimization

**Default (15s)**: Works for most scenarios

**Increase for slow networks**:
```bash
exec-across-windows 192.168.1.0-254 admin Pass123 whoami --timeout 30
```

**Decrease for fast networks**:
```bash
exec-across-windows 192.168.1.0-254 admin Pass123 whoami --timeout 5
```

## Advanced Usage Patterns

### Credential Spraying

Test a single password across many users:
```bash
# Create creds.txt with one password per user
administrator
Password123!
admin
Password123!
backup
Password123!
```

### Command Chaining

Execute multiple commands by separating with semicolons:
```bash
exec-across-windows 192.168.1.10 admin Pass123 "whoami; hostname; ipconfig"
```

### PowerShell One-Liners

Complex PowerShell works due to Base64 encoding:
```bash
exec-across-windows 192.168.1.10 admin Pass123 "Get-Process | Where-Object {$_.CPU -gt 100}"
```

### Comprehensive Testing

Try all methods to identify which work, often running commands multiple times:
```bash
exec-across-windows 192.168.1.10 admin Pass123 whoami --run-all
```

This reveals which execution paths are available for later exploitation.

## Detection & Evasion

### What Gets Logged

| Method | Primary Logs | Event IDs |
|--------|-------------|-----------|
| WinRM | WinRM Operational, Security | 4648, 4624 |
| SMBExec | Security | 4624, 4672 |
| WMI | WMI-Activity/Operational | N/A (often disabled) |
| RDP | Security | 4624, 4778, 4779 |
| PSExec | Security, System | 7045 (service creation) |
| AtExec | Security, Task Scheduler | 4698, 4699, 4700, 4701 |
| SSH | OpenSSH logs | N/A |
| MSSQL | SQL Server logs | N/A |

### Reducing Detection

1. **Method Selection**: WMI and SMBExec are generally lower noise than PSExec/WinRM
2. **No Output Retrieval**: Omit `-o` flag to reduce temp file creation
3. **Timing**: Longer timeouts and fewer threads reduce network noise
4. **Credential Management**: Use pass-the-hash to avoid plaintext passwords in memory

### EDR Considerations

Most EDRs detect:
- Service creation (PSExec)
- WMI command-line execution
- xp_cmdshell execution (MSSQL)

No execution method is completely undetectable. Choose based on environment monitoring, as this tool is not designed for stealth.

## Debugging

### Verbose Mode Analysis

Enable `-v` to see all attempts:
```bash
exec-across-windows 192.168.1.10 admin Pass123 whoami -v
```

Look for:
- **"Authentication failed"**: Wrong credentials
- **"Command executed"**: Success (even without `-o`)
- **"Connection failed"**: Network/firewall issue
- **"Timed out"**: Increase `--timeout` value

### Manual Tool Testing

If the wrapper fails, test tools directly. The commands being run will be provided in stdout.

This identifies if the issue is with exec-across-windows or the underlying tool.

## Limitations

- **No Kerberos support**: Only NTLM authentication currently
- **Windows targets only**: Linux/Unix systems not supported
- **No credential stuffing protection**: Can lock accounts with credential files

## Future Development

Planned features (see TODO in README):
- Kerberos authentication support
- Hostname resolution with proper DNS handling
- Domain-aware credential management
- Result output formatting (JSON, CSV)
