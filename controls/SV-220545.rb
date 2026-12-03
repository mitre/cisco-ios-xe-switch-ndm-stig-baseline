# frozen_string_literal: true

control 'SV-220545' do
  title 'The Cisco switch must be configured to automatically audit account enabling actions.'
  desc 'Once an attacker establishes initial access to a system, the attacker often attempts to create a persistent method of reestablishing access. One way to accomplish this is for the attacker to simply enable a new or disabled account. Notification of account enabling is one method for mitigating this risk. A comprehensive account management process will ensure an audit trail which documents the creation of application user accounts and notifies administrators and Information System Security Officers (ISSO). Such a process greatly reduces the risk that accounts will be surreptitiously created and provides logging that can be used for forensic purposes.'
  desc 'check', 'Review the switch configuration to determine if it automatically audits account enabling. The configuration should look similar to the example below:

archive
 log config
 logging enable

Note: Configuration changes can be viewed using the show archive log config all command.

If account enabling is not automatically audited, this is a finding.'
  desc 'fix', 'Configure the switch to log account enabling using the following commands:

SW4(config)#archive
SW4(config-archive)#log config
SW4(config-archive-log-cfg)#logging enable
SW4(config-archive-log-cfg)#logging size 1000
SW4(config-archive-log-cfg)#notify syslog contenttype plaintext
SW4(config-archive-log-cfg)#hidekeys
SW4(config-archive-log-cfg)#end'
  impact 0.5
  tag check_id: 'C-22260r508579_chk'
  tag severity: 'medium'
  tag gid: 'V-220545'
  tag rid: 'SV-220545r1186350_rule'
  tag stig_id: 'CISC-ND-000880'
  tag gtitle: 'SRG-APP-000319-NDM-000283'
  tag fix_id: 'F-22249r1186349_fix'
  tag 'documentable'
  tag legacy: ['SV-110545', 'V-101441']
  tag cci: ['CCI-002130']
  tag nist: ['AC-2 (4)']

  evidence = ndm_evidence

  describe 'Account enabling audit records' do
    it 'should enable configuration change logging under archive log config' do
      expect(NdmAccess.archive_logging?(evidence.config)).to be(true), NdmAccess::ARCHIVE_LOGGING_REQUIRED
    end
  end
end
