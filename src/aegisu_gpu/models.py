import torch.nn as nn

def build_model(model_name, in_channels, nclasses, image_size):
    if model_name == 'cnn':
        return nn.Sequential(
            nn.Conv2d(in_channels,32,3,padding=1),nn.BatchNorm2d(32),nn.ReLU(inplace=True),
            nn.MaxPool2d(2),
            nn.Conv2d(32,64,3,padding=1),nn.BatchNorm2d(64),nn.ReLU(inplace=True),
            nn.MaxPool2d(2),
            nn.Conv2d(64,128,3,padding=1),nn.ReLU(inplace=True),
            nn.AdaptiveAvgPool2d((1,1)),nn.Flatten(),
            nn.Linear(128,nclasses))
    if model_name == 'resnet18':
        from torchvision.models import resnet18
        model=resnet18(weights=None,num_classes=nclasses)
        model.conv1=nn.Conv2d(in_channels,64,3,1,1,bias=False)
        model.maxpool=nn.Identity()
        return model
    raise ValueError('choose cnn or resnet18')
