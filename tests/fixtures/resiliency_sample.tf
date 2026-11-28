resource "azurerm_storage_account" "app_data" {
  name                     = "resiliencyexamplestorage"
  resource_group_name      = "course-project"
  location                 = "East US 2"
  account_tier             = "Standard"
  account_replication_type = "GRS"
  access_tier              = "Cool"
}

resource "azurerm_linux_virtual_machine" "app" {
  name                = "resiliency-example-vm"
  resource_group_name = "course-project"
  location            = "East US 2"
  size                = "Standard_B2s"
}
