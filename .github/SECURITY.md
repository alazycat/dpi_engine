# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x.x   | ✓ |

## Reporting a Vulnerability

If you discover a security vulnerability in DPI Engine, please report it responsibly:

### How to Report

1. **Do NOT** open a public issue
2. Email security concerns to: [security@example.com]
3. Include the following information:
   - Description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Suggested fix (if any)

### Response Timeline

- **Initial Response**: Within 48 hours
- **Vulnerability Confirmation**: Within 7 days
- **Fix Development**: Depends on severity
  - Critical: 1-3 days
  - High: 7 days
  - Medium: 14 days
  - Low: 30 days

### Security Best Practices

When using DPI Engine:

1. **Never expose DPDK ports directly to untrusted networks**
2. **Use proper network segmentation**
3. **Keep DPDK and dependencies updated**
4. **Monitor logs for suspicious activity**
5. **Follow principle of least privilege**

### Known Security Considerations

1. **DPDK Ring IPC**: Data passed between processes should be validated
2. **File Restoration**: Restored files should be quarantined and scanned
3. **Memory Management**: mbuf leaks can lead to denial of service

### Security Checklist for Contributors

Before submitting code:

- [ ] No hardcoded credentials
- [ ] All user input validated
- [ ] No buffer overflow risks
- [ ] Proper error handling
- [ ] Memory safety verified
- [ ] No information leakage in logs

Thank you for helping keep DPI Engine secure!
