# frozen_string_literal: true

control 'SV-220547' do
  title 'The Cisco switch must be configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements.'
  desc 'In order to ensure network devices have a sufficient storage capacity in which to write the audit logs, they need to be able to allocate audit record storage capacity. The task of allocating audit record storage capacity is usually performed during initial device setup if it is modifiable.

The value for the organization-defined audit record storage requirement will depend on the amount of storage available on the network device, the anticipated volume of logs, the frequency of transfer from the network device to centralized log servers, and other factors.'
  desc 'check', 'Verify that the Cisco switch is configured with a logging buffer size. The configuration should look like the example below:

logging buffered xxxxxxxx informational

If a logging buffer size is not configured, this is a finding.

If the Cisco switch is not configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements, this is a finding.'
  desc 'fix', 'Configure the buffer size for logging as shown in the example below:

SW2(config)#logging buffered xxxxxxxx informational'
  impact 0.5
  tag check_id: 'C-22262r508585_chk'
  tag severity: 'medium'
  tag gid: 'V-220547'
  tag rid: 'SV-220547r961392_rule'
  tag stig_id: 'CISC-ND-000980'
  tag gtitle: 'SRG-APP-000357-NDM-000293'
  tag fix_id: 'F-22251r508586_fix'
  tag 'documentable'
  tag legacy: ['SV-110549', 'V-101445']
  tag cci: ['CCI-001849']
  tag nist: ['AU-4']

  evidence = ndm_evidence
  minimum = input('required_audit_buffer_bytes')

  describe 'Audit log buffer capacity' do
    it 'should explicitly allocate at least the site-required number of bytes' do
      value = evidence.config.value_of('logging buffered')
      size = value.to_s[/\A(?:(?:discriminator \S+|xml) )?(\d+)(?:\s|\z)/, 1].to_i
      # IOS interprets a number in the range 0–7 as a severity when there is no explicit byte count.
      expect(size).to be > 7, 'No audit log buffer size is explicitly configured.'
      evidence.manual_review 'Supply the documented site minimum in required_audit_buffer_bytes.' unless minimum.positive?
      expect(size).to be >= minimum
    end
  end
end
