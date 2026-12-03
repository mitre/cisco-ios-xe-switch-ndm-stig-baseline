# frozen_string_literal: true

control 'SV-220530' do
  title 'The Cisco switch must be configured to generate audit records containing the full-text recording of privileged commands.'
  desc 'Reconstruction of harmful events or forensic analysis is not possible if audit records do not contain enough information.

Organizations consider limiting the additional audit information to only that information explicitly needed for specific audit requirements. The additional information required is dependent on the type of information (i.e., sensitivity of the data and the environment within which it resides). At a minimum, the organization must audit full-text recording of privileged commands. The organization must maintain audit trails in sufficient detail to reconstruct events to determine the cause and impact of compromise.'
  desc 'check', 'Review the Cisco switch configuration to verify that it is compliant with this requirement. The configuration example below will log all configuration changes.

archive
 log config
 logging enable

Note: Configuration changes can be viewed using the show archive log config all command.

If the Cisco switch is not configured to generate audit records of configuration changes, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to log all configuration changes as shown in the example below:

SW4(config)#archive
SW4(config-archive)#log config
SW4(config-archive-log-cfg)#logging enable
SW4(config-archive-log-cfg)#logging size 1000
SW4(config-archive-log-cfg)#notify syslog contenttype plaintext
SW4(config-archive-log-cfg)#hidekeys
SW4(config-archive-log-cfg)#end'
  impact 0.5
  tag check_id: 'C-22245r508534_chk'
  tag severity: 'medium'
  tag gid: 'V-220530'
  tag rid: 'SV-220530r1186348_rule'
  tag stig_id: 'CISC-ND-000330'
  tag gtitle: 'SRG-APP-000101-NDM-000231'
  tag fix_id: 'F-22234r1186347_fix'
  tag 'documentable'
  tag legacy: ['SV-110515', 'V-101411']
  tag cci: ['CCI-000135']
  tag nist: ['AU-3 (1)']

  evidence = ndm_evidence
  describe 'Audit logging for full-text configuration commands' do
    it 'enables logging under archive log config' do
      expect(NdmAccess.archive_logging?(evidence.config)).to be(true), NdmAccess::ARCHIVE_LOGGING_REQUIRED
    end
  end
end
