resource "azurerm_storage_account" "data" {
  name                     = "moduleexamplestorage"
  resource_group_name      = "course-project"
  location                 = var.location
  account_tier             = "Standard"
  account_replication_type = "ZRS"
}
