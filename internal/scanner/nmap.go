package scanner

import (
	"context"
	"encoding/xml"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"veraxcore/internal/executor"
	"veraxcore/internal/model"
)

type Nmap struct {
	Executor executor.ToolExecutor
	Binary   string
	Timeout  time.Duration
}

func (scanner Nmap) Scan(ctx context.Context, target model.Target, profile model.Profile) model.PortScan {
	ports := make([]string, len(profile.Nmap.Ports))
	for i, port := range profile.Nmap.Ports {
		ports[i] = strconv.Itoa(port)
	}
	args := []string{"-sT", "-Pn", "-n", "--unprivileged", "--max-retries", "1", "-p", strings.Join(ports, ","), "-oX", "-", target.Host}
	if ip := net.ParseIP(target.Host); ip != nil && ip.To4() == nil {
		args = append([]string{"-6"}, args...)
	}
	result, err := scanner.Executor.Execute(ctx, executor.Command{Name: scanner.Binary, Args: args, Timeout: scanner.Timeout})
	scan := model.PortScan{Execution: execution("nmap", result, err), Ports: []model.PortFact{}}
	if err != nil {
		return scan
	}
	parsed, err := ParseNmapXML(result.Stdout, profile.Nmap.Ports)
	if err != nil {
		invalidOutput(&scan.Execution, fmt.Errorf("parse Nmap: %w", err))
		return scan
	}
	scan.Ports = parsed
	return scan
}

type nmapDocument struct {
	XMLName xml.Name `xml:"nmaprun"`
	Scan    []struct {
		Protocol string `xml:"protocol,attr"`
		Services string `xml:"services,attr"`
	} `xml:"scaninfo"`
	Hosts []struct {
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []struct {
			Address string `xml:"addr,attr"`
			Type    string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports struct {
			Ports []struct {
				Protocol string `xml:"protocol,attr"`
				ID       int    `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name string `xml:"name,attr"`
				} `xml:"service"`
			} `xml:"port"`
			Extra []struct {
				State string `xml:"state,attr"`
				Count int    `xml:"count,attr"`
			} `xml:"extraports"`
		} `xml:"ports"`
	} `xml:"host"`
	Stats struct {
		Finished struct {
			Exit string `xml:"exit,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

// ParseNmapXML can be used without starting a process or opening a database.
func ParseNmapXML(output string, requested []int) ([]model.PortFact, error) {
	var document nmapDocument
	if err := xml.Unmarshal([]byte(output), &document); err != nil {
		return nil, err
	}
	if document.Stats.Finished.Exit != "success" || len(document.Hosts) != 1 || document.Hosts[0].Status.State != "up" {
		return nil, fmt.Errorf("expected a completed scan of exactly one available host")
	}
	covered := make(map[int]bool)
	for _, scan := range document.Scan {
		if scan.Protocol != "tcp" {
			continue
		}
		for _, item := range strings.Split(scan.Services, ",") {
			startText, endText, hasRange := strings.Cut(item, "-")
			start, err := strconv.Atoi(startText)
			if err != nil || start < 1 || start > 65535 {
				return nil, fmt.Errorf("invalid Nmap scan coverage")
			}
			end := start
			if hasRange {
				end, err = strconv.Atoi(endText)
				if err != nil || end < start || end > 65535 {
					return nil, fmt.Errorf("invalid Nmap scan coverage range")
				}
			}
			for port := start; port <= end; port++ {
				covered[port] = true
			}
		}
	}
	if len(requested) == 0 {
		return nil, fmt.Errorf("no requested ports")
	}
	for _, port := range requested {
		if !covered[port] {
			return nil, fmt.Errorf("TCP %d was not covered by this scan", port)
		}
	}
	host := document.Hosts[0]
	address := ""
	for _, candidate := range host.Addresses {
		if candidate.Type == "ipv4" || candidate.Type == "ipv6" {
			address = candidate.Address
			break
		}
	}
	if address == "" {
		return nil, fmt.Errorf("Nmap host address is missing")
	}
	var facts []model.PortFact
	seen := make(map[int]bool)
	for _, port := range host.Ports.Ports {
		if port.Protocol != "tcp" || !slices.Contains(requested, port.ID) {
			continue
		}
		if seen[port.ID] || port.State.State == "" {
			return nil, fmt.Errorf("duplicate or empty state for TCP %d", port.ID)
		}
		seen[port.ID] = true
		facts = append(facts, model.PortFact{Host: address, Protocol: "tcp", Port: port.ID, State: port.State.State, Service: port.Service.Name})
	}
	// Nmap compresses uniformly closed/filtered ports into an extraports group.
	// Expand only when the entire scanned range and the count are unambiguous.
	if len(covered) == len(requested) && len(host.Ports.Extra) == 1 {
		extra := host.Ports.Extra[0]
		if extra.State != "" && extra.Count == len(requested)-len(seen) {
			for _, port := range requested {
				if !seen[port] {
					facts = append(facts, model.PortFact{Host: address, Protocol: "tcp", Port: port, State: extra.State})
				}
			}
		}
	}
	return facts, nil
}
