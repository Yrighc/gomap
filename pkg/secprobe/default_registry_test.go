package secprobe

import "testing"

func TestRegisterDefaultProbersRegistersAllBuiltinAtomicProviders(t *testing.T) {
	r := NewRegistry()
	RegisterDefaultProbers(r)

	credCandidates := []SecurityCandidate{
		{Service: "activemq", Port: 61613},
		{Service: "ftp", Port: 21},
		{Service: "imap", Port: 143},
		{Service: "kafka", Port: 9092},
		{Service: "ldap", Port: 389},
		{Service: "pop3", Port: 110},
		{Service: "ssh", Port: 22},
		{Service: "telnet", Port: 23},
		{Service: "mysql", Port: 3306},
		{Service: "postgresql", Port: 5432},
		{Service: "redis", Port: 6379},
		{Service: "elasticsearch", Port: 9200},
		{Service: "mssql", Port: 1433},
		{Service: "smtp", Port: 587},
		{Service: "oracle", Port: 1521},
		{Service: "snmp", Port: 161},
		{Service: "amqp", Port: 5672},
		{Service: "rdp", Port: 3389},
		{Service: "vnc", Port: 5900},
		{Service: "smb", Port: 445},
		{Service: "mongodb", Port: 27017},
		{Service: "zabbix", Port: 80},
		{Service: "neo4j", Port: 7474},
	}

	for _, candidate := range credCandidates {
		t.Run("cred_"+candidate.Service, func(t *testing.T) {
			if !r.hasCapability(candidate, ProbeKindCredential) {
				t.Fatalf("expected credential capability for %+v", candidate)
			}
			if _, ok := r.lookupAtomicCredential(candidate); !ok {
				t.Fatalf("expected atomic credential plugin for %+v", candidate)
			}
		})
	}

	unauthCandidates := []SecurityCandidate{
		{Service: "redis", Port: 6379},
		{Service: "mongodb", Port: 27017},
		{Service: "zookeeper", Port: 2181},
		{Service: "memcached", Port: 11211},
	}

	for _, candidate := range unauthCandidates {
		t.Run("unauth_"+candidate.Service, func(t *testing.T) {
			if !r.hasCapability(candidate, ProbeKindUnauthorized) {
				t.Fatalf("expected unauthorized capability for %+v", candidate)
			}
			if _, ok := r.lookupAtomicUnauthorized(candidate); !ok {
				t.Fatalf("expected atomic unauthorized checker for %+v", candidate)
			}
		})
	}
}

func TestDefaultRegistryDelegatesToRegisterDefaultProbers(t *testing.T) {
	defaultRegistry := DefaultRegistry()
	registeredRegistry := NewRegistry()
	RegisterDefaultProbers(registeredRegistry)

	tests := []struct {
		candidate SecurityCandidate
		kind      ProbeKind
	}{
		{candidate: SecurityCandidate{Service: "ssh", Port: 22}, kind: ProbeKindCredential},
		{candidate: SecurityCandidate{Service: "redis", Port: 6379}, kind: ProbeKindUnauthorized},
		{candidate: SecurityCandidate{Service: "mongodb", Port: 27017}, kind: ProbeKindUnauthorized},
		{candidate: SecurityCandidate{Service: "zookeeper", Port: 2181}, kind: ProbeKindUnauthorized},
		{candidate: SecurityCandidate{Service: "mongodb", Port: 27017}, kind: ProbeKindCredential},
		{candidate: SecurityCandidate{Service: "memcached", Port: 11211}, kind: ProbeKindUnauthorized},
	}

	for _, tt := range tests {
		if defaultRegistry.hasCapability(tt.candidate, tt.kind) != registeredRegistry.hasCapability(tt.candidate, tt.kind) {
			t.Fatalf("parity mismatch for %+v (%s)", tt.candidate, tt.kind)
		}
	}
}

func TestDefaultRegistryKeepsStrictPortSemanticsForAtomicSNMPAndOracle(t *testing.T) {
	r := DefaultRegistry()

	if _, ok := r.lookupAtomicCredential(SecurityCandidate{Service: "snmp", Port: 161}); !ok {
		t.Fatal("expected snmp atomic credential plugin on port 161")
	}
	if _, ok := r.lookupAtomicCredential(SecurityCandidate{Service: "snmp", Port: 162}); ok {
		t.Fatal("expected snmp atomic credential plugin to reject non-161 port")
	}
	if _, ok := r.lookupAtomicCredential(SecurityCandidate{Service: "oracle", Port: 1521}); !ok {
		t.Fatal("expected oracle atomic credential plugin on port 1521")
	}
	if _, ok := r.lookupAtomicCredential(SecurityCandidate{Service: "oracle", Port: 1522}); ok {
		t.Fatal("expected oracle atomic credential plugin to reject non-1521 port")
	}
}
