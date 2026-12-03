# frozen_string_literal: true

control 'SV-220561' do
  title 'The Cisco switch must be configured to generate log records for privileged activities.'
  desc 'Without generating audit records that are specific to the security and mission needs of the organization, it would be difficult to establish, correlate, and investigate the events relating to an incident or identify those responsible for one.

Audit records can be generated from various components within the network device (e.g., module or policy filter).'
  desc 'check', 'Review the Cisco switch configuration to verify that it is compliant with this requirement as shown in the example configurations below:

archive
 log config
 logging enable

If the Cisco switch is not configured to generate log records for privileged activities, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to generate log records for privileged activities as shown in the example below:

SW4(config)#archive
SW4(config-archive)#log config
SW4(config-archive-log-cfg)#logging enable
SW4(config-archive-log-cfg)#logging size 1000
SW4(config-archive-log-cfg)#notify syslog contenttype plaintext
SW4(config-archive-log-cfg)#hidekeys
SW4(config-archive-log-cfg)#end'
  impact 0.5
  tag check_id: 'C-22276r508627_chk'
  tag severity: 'medium'
  tag gid: 'V-220561'
  tag rid: 'SV-220561r1186354_rule'
  tag stig_id: 'CISC-ND-001270'
  tag gtitle: 'SRG-APP-000504-NDM-000321'
  tag fix_id: 'F-22265r1186353_fix'
  tag 'documentable'
  tag legacy: ['SV-110577', 'V-101473']
  tag cci: ['CCI-000172']
  tag nist: ['AU-12 c']

  evidence = ndm_evidence
  describe 'Audit logging for privileged activity' do
    it 'enables logging in archive log config' do
      expect(NdmAccess.archive_logging?(evidence.config)).to be(true), NdmAccess::ARCHIVE_LOGGING_REQUIRED
    end
  end
end
