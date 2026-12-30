# Throwaway Rocky Linux 9 VM for trying the role safely.
#   vagrant up
#   ansible-playbook -i inventory/vagrant.yml site.yml --check --diff
#   ansible-playbook -i inventory/vagrant.yml site.yml --diff
#   vagrant destroy -f
Vagrant.configure("2") do |config|
  config.vm.box = "bento/rockylinux-9"
  config.vm.hostname = "rocky9"
  config.vm.define "rocky9"
  config.vm.provider "virtualbox" do |vb|
    vb.memory = 2048
    vb.cpus = 2
  end
end
