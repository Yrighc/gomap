package connect

// 连接与服务识别模块
import (
	"bytes"
	"context"
	"github.com/yrighc/gomap/config/common"
	"github.com/yrighc/gomap/internal/achieve"
	"github.com/yrighc/gomap/internal/connutil"
	"github.com/yrighc/gomap/internal/separate"
	"net"
	"strings"
	"time"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/transform"
)

func CheckStartTLSUpgrade(conn net.Conn, protocol string) (bool, string) {
	return CheckStartTLSUpgradeContext(context.Background(), conn, protocol)
}

func CheckStartTLSUpgradeContext(ctx context.Context, conn net.Conn, protocol string) (bool, string) {
	defer connutil.CloseOnCancel(ctx, conn)()
	if ctx.Err() != nil {
		return false, ""
	}
	var cmd string

	switch protocol {
	// case "smtp":
	// 	cmd = "EHLO test.com\r\n"
	// case "imap":
	// 	cmd = "a1 CAPABILITY\r\n"
	// case "pop3":
	// 	cmd = "STLS\r\n"
	case "ftp":
		cmd = "AUTH TLS\r\n"
	default:
		return false, ""
	}

	conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := conn.Write([]byte(cmd))
	if err != nil {
		return false, ""
	}

	if ctx.Err() != nil {
		return false, ""
	}
	reply := make([]byte, 1024)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(reply)
	if err != nil || n == 0 {
		return false, ""
	}
	response := string(reply[:n])

	switch protocol {
	case "ftp":
		if strings.HasPrefix(response, "234") {
			return true, response
		}
	}

	return false, response
}

// checkSpecialService 处理特定端口的服务识别逻辑
func CheckSpecialService(ip string, port int, unweak bool) (banner, subject, dns, service, version string, weak common.UsePwd, ok bool) {
	return CheckSpecialServiceContext(context.Background(), ip, port, unweak, nil)
}

func CheckSpecialServiceContext(ctx context.Context, ip string, port int, unweak bool, onTLS func(string, string)) (banner, subject, dns, service, version string, weak common.UsePwd, ok bool) {
	weak = common.UsePwd{Username: "null", Password: "null"}
	if ctx.Err() != nil {
		return "", "", "", "", "", weak, false
	}

	var handle = func(svc, ver, b string) (string, string, string, string, string, common.UsePwd, bool) {
		if ctx.Err() != nil {
			return "", "", "", "", "", weak, false
		}
		if unweak {
			if handler, exists := achieve.ServiceBlasts[svc]; exists {
				weak = handler(ip, port, false)
			}
		}
		return b, "", "", svc, ver, weak, true
	}

	switch port {
	case 53:
		banner = separate.ParseDNSContext(ctx, ip, port)
		if banner != "" {
			return handle("dns-tcp", "", banner)
		}
	case 23:
		banner = separate.ParseTelnetContext(ctx, ip, port)
		if banner != "" {
			service = "telnet"
			for _, rule := range common.NmapData.NullProbeMatchRules {
				if ctx.Err() != nil {
					return "", "", "", "", "", weak, false
				}
				if match, _ := rule.Regex.FindStringMatch(banner); match != nil {
					return handle(rule.Name, rule.Service, banner)
				}
			}
			return handle("telnet", "", banner)
		}
	case 1723:
		banner, _ = separate.SendPPTPRequestContext(ctx, ip, port)
		if banner != "" {
			return handle("pptp", "MikroTik PPTP VPN", banner)
		}
	case 3389, 3388:
		banner = separate.RdpSSLParseContext(ctx, ip, port, onTLS)
		if banner != "" {
			return handle("rdp/ssl", "Microsoft RDP", banner)
		}

	case 587:
		banner = separate.ParseSMTPStartTLSContext(ctx, ip, port, onTLS)
		if banner != "" {
			service = "smtp/ssl"
			return handle("smtp/ssl", "SMTP TLS", banner)
		}
	case 993:
		banner = separate.ParseIMapStartTLSContext(ctx, ip, port, onTLS)
		if banner != "" {
			service = "imap/ssl"
			return handle("imap/ssl", "IMAP TLS", banner)
		}
	case 995:
		banner = separate.ParsePop3StartTLSContext(ctx, ip, port, onTLS)
		if banner != "" {
			service = "pop3/ssl"
			return handle("pop3/ssl", "POP3 TLS", banner)
		}
	}
	return "", "", "", "", "", weak, false
}

// getProbeBytes 根据 probe 字符串生成对应的字节数组
func GetProbeBytes(probeStr string) []byte {
	var probeBytes []byte
	if strings.Contains(probeStr, "\\x") {
		probeBytes, _ = achieve.HexStringToBytes(probeStr)
	} else {
		probeStr = strings.ReplaceAll(probeStr, "\\r", "\r")
		probeStr = strings.ReplaceAll(probeStr, "\\n", "\n")
		probeBytes = []byte(probeStr)
	}
	if len(probeBytes) == 0 {
		probeBytes, _ = achieve.SpecialStringToBytes(probeStr)
	}
	return probeBytes
}

// readWithTimeout 从连接中读取数据（带超时），并对读取到的内容进行字符集转换
func ReadWithTimeout(conn net.Conn, buf []byte, timeout time.Duration) string {
	return ReadWithTimeoutContext(context.Background(), conn, buf, timeout)
}

func ReadWithTimeoutContext(ctx context.Context, conn net.Conn, buf []byte, timeout time.Duration) string {
	// 仅取消时关闭连接；正常返回后的连接仍由调用方持有。
	defer connutil.CloseOnCancel(ctx, conn)()
	if ctx.Err() != nil {
		return ""
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return ""
	}
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return ""
	}

	decoder := charmap.ISO8859_1.NewDecoder()
	reader := transform.NewReader(bytes.NewReader(buf[:n]), decoder)

	// 用小缓冲读 transform.Reader（不用 ReadAll）
	tmp := make([]byte, 1024)
	var output bytes.Buffer
	for {
		sn, err := reader.Read(tmp)
		if sn > 0 {
			output.Write(tmp[:sn])
		}
		if err != nil {
			break
		}
	}
	return output.String()
}

func MatchRules(response string, rules []common.MatchRule, isSSL bool, unweak bool, ip string, port int) (string, string, common.UsePwd, bool) {
	return MatchRulesContext(context.Background(), response, rules, isSSL, unweak, ip, port)
}

func MatchRulesContext(ctx context.Context, response string, rules []common.MatchRule, isSSL bool, unweak bool, ip string, port int) (string, string, common.UsePwd, bool) {
	for _, r := range rules {
		if ctx.Err() != nil {
			return "", "", common.UsePwd{Username: "null", Password: "null"}, false
		}
		match, err := r.Regex.FindStringMatch(response)
		if err != nil {
			continue // 正则匹配出错，跳过
		} else if match != nil {
			var svc string
			if isSSL {
				if strings.Contains(r.Name, "ssl/") {
					svc = strings.Replace(r.Name, "ssl/", "", 1) + "/ssl"
				} else {
					svc = r.Name + "/ssl"
				}
			} else {
				svc = r.Name
			}
			ver := r.Service
			var w = common.UsePwd{
				Username: "null",
				Password: "null",
			}
			if unweak {
				if handler, exists := achieve.ServiceBlasts[svc]; exists {
					w = handler(ip, port, isSSL)
				} else {
					for key, handler := range achieve.ServiceBlasts {
						if strings.Contains(ver, key) {
							w = handler(ip, port, isSSL)
							break
						}
					}
				}
			}
			return svc, ver, w, true

		}
	}
	return "", "", common.UsePwd{Username: "null", Password: "null"}, false
}
