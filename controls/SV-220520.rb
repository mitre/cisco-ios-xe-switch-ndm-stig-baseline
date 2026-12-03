# frozen_string_literal: true

control 'SV-220520' do
  title 'The Cisco switch must be configured to automatically audit account modification.'
  desc 'Since the accounts in the network device are privileged or system-level accounts, account management is vital to the security of the network device. Account management by a designated authority ensures access to the network device is being controlled in a secure manner by granting access to only authorized personnel with the appropriate and necessary privileges. Auditing account modification along with an automatic notification to appropriate individuals will provide the necessary reconciliation that account management procedures are being followed. If modifications to management accounts are not audited, reconciliation of account management procedures cannot be tracked.'
  desc 'check', 'Review the switch configuration to determine if it automatically audits account modification. The configuration should look similar to the example below:

archive
 log config
 logging enable

Note: Configuration changes can be viewed using the show archive log config all command.

If account modification is not automatically audited, this is a finding.'
  desc 'fix', 'Configure the switch to log account modification using the following commands:

SW4(config)#archive
SW4(config-archive)#log config
SW4(config-archive-log-cfg)#logging enable
SW4(config-archive-log-cfg)#logging size 1000
SW4(config-archive-log-cfg)#notify syslog contenttype plaintext
SW4(config-archive-log-cfg)#hidekeys
SW4(config-archive-log-cfg)#end'
  impact 0.5
  tag check_id: 'C-22235r508504_chk'
  tag severity: 'medium'
  tag gid: 'V-220520'
  tag rid: 'SV-220520r1186340_rule'
  tag stig_id: 'CISC-ND-000100'
  tag gtitle: 'SRG-APP-000027-NDM-000209'
  tag fix_id: 'F-22224r1186339_fix'
  tag 'documentable'
  tag legacy: ['SV-110477', 'V-101373']
  tag cci: ['CCI-001403']
  tag nist: ['AC-2 (4)']

  evidence = ndm_evidence
  describe 'Audit logging for account modification' do
    it 'enables logging under archive log config' do
      expect(NdmAccess.archive_logging?(evidence.config)).to be(true), NdmAccess::ARCHIVE_LOGGING_REQUIRED
    end
  end
end
