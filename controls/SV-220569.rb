# frozen_string_literal: true

require 'date'

control 'SV-220569' do
  title 'The Cisco switch must be running an IOS release that is currently supported by Cisco Systems.'
  desc 'Network devices running an unsupported operating system lack current security fixes required to mitigate the risks associated with recent vulnerabilities. Running a supported release also enables operations to maintain a stable and reliable network provided by improved quality of service and security features.'
  desc 'check', 'Verify that the switch is in compliance with this requirement by having the switch administrator enter the following command:

show version

Verify that the release is still supported by Cisco. All releases supported by Cisco can be found on the following URL:

www.cisco.com/c/en/us/support/ios-nx-os-software

If the switch is not running a supported release, this is a finding.'
  desc 'fix', 'Upgrade the switch to a supported release.'
  impact 0.7
  tag check_id: 'C-22284r508651_chk'
  tag severity: 'high'
  tag gid: 'V-220569'
  tag rid: 'SV-220569r961863_rule'
  tag stig_id: 'CISC-ND-001470'
  tag gtitle: 'SRG-APP-000516-NDM-000351'
  tag fix_id: 'F-22273r508652_fix'
  tag 'documentable'
  tag legacy: ['SV-110593', 'V-101489']
  tag cci: ['CCI-000366', 'CCI-002605']
  tag nist: ['CM-6 b', 'SI-2 c']

  windows = input('ios_xe_support_windows')

  describe cisco_ios do
    it 'runs a release supported by Cisco' do |example|
      release = subject.version
      parts = release.match(/\A(\d+)\.(\d+)\.\d+[a-z]*(?:\.?(E))?\z/)
      train = "#{parts[1].to_i}.#{parts[2].to_i}#{parts[3]}" if parts
      dates = Array(windows[train])
      earliest = dates.first
      latest = dates.last
      today = Date.today.iso8601
      expect(today).to be <= latest, "Cisco support for IOS XE #{release} ended by #{latest}." if latest
      if !earliest || today > earliest
        example.metadata[:description] = "Verify Cisco support for IOS XE #{release} on this switch."
        skip example.description
      end
    end
  end
end
