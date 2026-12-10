# frozen_string_literal: true

control 'SV-220538' do
  title 'The Cisco switch must be configured to enforce password complexity by requiring that at least one uppercase character be used.'
  desc 'Use of a complex passwords helps to increase the time and resources required to compromise the password. Password complexity, or strength, is a measure of the effectiveness of a password in resisting attempts at guessing and brute-force attacks.

Password complexity is one factor of several that determine how long it takes to crack a password. The more complex the password is, the greater the number of possible combinations that need to be tested before the password is compromised.

Multifactor authentication (MFA) is required for all administrative and user accounts on network devices, except for an account of last resort and (where applicable) a root account. Passwords should only be used when MFA using PKI is not available, and for the account of last resort and root account.'
  desc 'check', 'Review the Cisco switch configuration to verify that it is compliant with this requirement as shown in the example below:

aaa new-model
!
!
aaa common-criteria policy PASSWORD_POLICY
 upper-case 1

If the Cisco switch is not configured to enforce password complexity by requiring that at least one uppercase character be used, this is a finding.'
  desc 'fix', 'Configure the Cisco switch to enforce password complexity by requiring that at least one uppercase character be used as shown in the example below:

SW1(config)#aaa common-criteria policy PASSWORD_POLICY
SW1(config-cc-policy)#upper-case 1
SW1(config-cc-policy)#exit'
  impact 0.5
  tag check_id: 'C-22253r991913_chk'
  tag severity: 'medium'
  tag gid: 'V-220538'
  tag rid: 'SV-220538r991915_rule'
  tag stig_id: 'CISC-ND-000570'
  tag gtitle: 'SRG-APP-000166-NDM-000254'
  tag fix_id: 'F-22242r991914_fix'
  tag 'documentable'
  tag legacy: ['SV-110531', 'V-101427']
  tag cci: ['CCI-004066']
  tag nist: ['IA-5 (1) (h)']

  policies = cisco_ios_running_config.sections('aaa common-criteria policy')

  describe 'Common Criteria password policies' do
    it 'requires at least 1 uppercase character in every policy' do
      offenders = policies.filter_map do |policy|
        count = policy.value_of('upper-case')
        next if count.to_i >= 1

        "#{policy.value} (upper-case #{count || 'not configured'})"
      end
      expect(offenders).to be_empty, "Policies must require at least 1 uppercase character: #{offenders.join(', ')}"
    end
  end
end
