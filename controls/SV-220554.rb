# frozen_string_literal: true

control 'SV-220554' do
  title 'The Cisco switch must be configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based.'
  desc 'If Network Time Protocol is not authenticated, an attacker can introduce a rogue NTP server. This rogue server can then be used to send incorrect time information to network devices, which will make log timestamps inaccurate and affect scheduled actions. NTP authentication is used to prevent this tampering by authenticating the time source.'
  desc 'check', 'Review the Cisco switch configuration to verify that it is compliant with this requirement as shown in the configuration example below:

ntp authentication-key 1 hmac-sha2-256 xxxxxx
ntp authenticate
ntp trusted-key 1
ntp server x.x.x.x key 1
ntp server y.y.y.y key 1

If the Cisco switch is not configured to authenticate NTP sources using authentication that is cryptographically based, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to authenticate NTP sources using authentication that is cryptographically based as shown in the example below:

SW2(config)#ntp authenticate
SW2(config)#ntp authentication-key 1 hmac-sha2-256 xxxxxx
SW2(config)#ntp trusted-key 1
SW2(config)#ntp server x.x.x.x key 1
SW2(config)#ntp server y.y.y.y key 1'
  impact 0.5
  tag check_id: 'C-22269r1107158_chk'
  tag severity: 'medium'
  tag gid: 'V-220554'
  tag rid: 'SV-220554r1107160_rule'
  tag stig_id: 'CISC-ND-001150'
  tag gtitle: 'SRG-APP-000395-NDM-000347'
  tag fix_id: 'F-22258r1107159_fix'
  tag 'documentable'
  tag legacy: ['SV-110563', 'V-101459']
  tag cci: ['CCI-001967']
  tag nist: ['IA-3 (1)']

  approved = input('approved_ntp_key_algorithms')

  describe cisco_ios_running_config do
    it { should have_line('ntp authenticate'), 'NTP authentication is disabled.' }
    it { should have_section('ntp server'), 'No NTP servers are configured.' }

    it 'authenticates every NTP server with a defined, trusted key' do
      keys = subject.sections('ntp authentication-key').filter_map do |key|
        id, algorithm, value = key.value.to_s.split
        id if value && approved.include?(algorithm)
      end
      trusted = subject.sections('ntp trusted-key').filter_map do |key|
        range = key.value.to_s.match(/\A(\d+)(?:\s*-\s*(\d+))?\z/)
        (range[1].to_i..(range[2] || range[1]).to_i) if range
      end
      offenders = subject.sections('ntp server').reject do |server|
        id = server.line[/ key (\d+)(?: |\z)/, 1]
        keys.include?(id) && trusted.any? { |range| range.cover?(id.to_i) }
      end
      expect(offenders).to be_empty, "NTP servers missing a trusted cryptographic key: #{offenders.join(', ')}."
    end
  end
end
